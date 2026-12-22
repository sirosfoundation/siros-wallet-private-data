use js_sys::Uint8Array;
use siros_wallet_private_data::cose::keys::Key;
use siros_wallet_private_data::hash::Hash;
use siros_wallet_private_data::trusted_passkey_chain::{
	Chain, ChainSigner, Error, PackedStep, Passkey, PasskeyRecord,
	PasskeyRecords, Unlocked, create_chain, create_next_step_adding_passkey,
	create_next_step_removing_passkey, load_chain, reload_chain, unlock_passkey,
	unverified_passkeys,
};
use wasm_bindgen::prelude::*;

use crate::crypto::WebCrypto;
use crate::errors::js_error;
use crate::utils::{byte_arrays, web_crypto};

#[wasm_bindgen]
pub struct TrustedPasskeyChain {
	inner: Chain,
	unlocked: Option<Unlocked>,
	crypto: WebCrypto,
}

impl TrustedPasskeyChain {
	pub(crate) fn inner(&self) -> &Chain {
		&self.inner
	}

	/// The chain signer. Only set after a passkey unlock, never on a restored
	/// chain.
	pub(crate) fn chain_signer(&self) -> Result<&ChainSigner, JsValue> {
		let Some(unlocked) = &self.unlocked else {
			return Err(js_error(Error::UnlockFailed(
				"changing the chain needs a passkey unlock",
			)));
		};

		Ok(unlocked.signer())
	}
}

#[wasm_bindgen]
impl TrustedPasskeyChain {
	/// Creates a new trusted passkey chain with the given passkey
	pub async fn create(
		#[wasm_bindgen(js_name = credentialId)] credential_id: Vec<u8>,
		#[wasm_bindgen(js_name = prfInput)] prf_input: Vec<u8>,
		#[wasm_bindgen(js_name = prfOutput)] prf_output: Vec<u8>,
	) -> Result<Self, JsValue> {
		let crypto = web_crypto()?;
		let (passkey, unlocked) =
			Passkey::new(&crypto, credential_id, prf_input, &prf_output)
				.await
				.map_err(js_error)?;

		let (chain, _, _) =
			create_chain(&crypto, passkey.clone(), unlocked.signer().clone())
				.await
				.map_err(js_error)?;

		let created = Self {
			inner: chain,
			unlocked: Some(unlocked),
			crypto,
		};

		Ok(created)
	}

	/// Loads a passkey trust chain from steps and keys
	pub async fn load(
		steps: JsValue,
		#[wasm_bindgen(js_name = passkeyRecords)] passkey_records: JsValue,
		#[wasm_bindgen(js_name = credentialId)] credential_id: Vec<u8>,
		#[wasm_bindgen(js_name = prfOutput)] prf_output: Vec<u8>,
		remembered: Option<Vec<u8>>,
	) -> Result<Self, JsValue> {
		let crypto = web_crypto()?;
		let byte_steps = byte_arrays(&steps);
		let packed_steps = byte_steps
			.iter()
			.map(|b| PackedStep::from_bytes(b))
			.collect::<Result<Vec<_>, _>>()
			.map_err(js_error)?;

		let passkey_records = parse_passkey_records(&passkey_records);

		let remembered = remembered
			.map(|bytes| Hash::from_bytes(&bytes))
			.transpose()
			.map_err(|_| js_error(Error::InvalidInput("invalid remembered hash")))?;

		let (current_passkey, unlocked) = unlock_passkey(
			&crypto,
			&packed_steps,
			&passkey_records,
			&credential_id,
			&prf_output,
		)
		.await
		.map_err(js_error)?;

		let chain = load_chain(
			&crypto,
			packed_steps,
			passkey_records,
			&credential_id,
			current_passkey.chain_signing_key(),
			remembered,
		)
		.await
		.map_err(js_error)?;

		let created = Self {
			inner: chain,
			crypto,
			unlocked: Some(unlocked),
		};

		Ok(created)
	}

	/// Reloads a chain without a passkey unlock, from the step remembered
	/// at the last login. The result can't sign or change the chain.
	pub async fn reload(
		steps: JsValue,
		#[wasm_bindgen(js_name = passkeyRecords)] passkey_records: JsValue,
		#[wasm_bindgen(js_name = credentialId)] credential_id: Vec<u8>,
		remembered: Vec<u8>,
	) -> Result<Self, JsValue> {
		let crypto = web_crypto()?;
		let byte_steps = byte_arrays(&steps);
		let packed_steps = byte_steps
			.iter()
			.map(|b| PackedStep::from_bytes(b))
			.collect::<Result<Vec<_>, _>>()
			.map_err(js_error)?;
		let remembered = Hash::from_bytes(&remembered)
			.map_err(|_| js_error(Error::InvalidInput("invalid remembered hash")))?;

		let passkey_records = parse_passkey_records(&passkey_records);

		let chain = reload_chain(
			&crypto,
			packed_steps,
			passkey_records,
			&credential_id,
			remembered,
		)
		.await
		.map_err(js_error)?;

		Ok(Self {
			inner: chain,
			crypto,
			unlocked: None,
		})
	}

	/// Returns the number of rejected chain steps (if any)
	#[wasm_bindgen(js_name = rejectedSteps)]
	pub fn rejected_steps(&self) -> usize {
		self.inner.rejected_steps()
	}

	/// Returns the reason for chain rejection (if any)
	#[wasm_bindgen(js_name = rejectedReason)]
	pub fn rejected_reason(&self) -> Option<String> {
		self.inner.rejected_reason()
	}

	/// Appends a new step to the chain
	pub async fn append(
		&mut self,
		step: Vec<u8>,
		#[wasm_bindgen(js_name = newPasskeyRecords)] new_passkey_records: JsValue,
	) -> Result<(), JsValue> {
		let packed_step = PackedStep::from_bytes(&step).map_err(js_error)?;
		let new_passkey_records = parse_passkey_records(&new_passkey_records);

		self
			.inner
			.append(&self.crypto, packed_step, new_passkey_records)
			.await
			.map_err(js_error)
	}

	/// Returns the trusted passkeys in the last step
	#[wasm_bindgen(js_name = trustedPasskeys)]
	pub fn trusted_passkeys(&self) -> Result<Vec<TrustedPasskey>, JsValue> {
		let trusted_passkeys = self
			.inner
			.trusted_passkeys()
			.map_err(js_error)?
			.iter()
			.map(|p| TrustedPasskey {
				credential_id: p.credential_id().to_vec(),
				prf_input: p.prf_input().to_vec(),
				recipient_key: p.recipient_key().public().bytes().to_vec(),
			})
			.collect();

		Ok(trusted_passkeys)
	}

	/// Read before any check, to know what to prompt the passkey with.
	/// A wrong PRF input from a bad backend only makes the unlock fail.
	#[wasm_bindgen(js_name = unverifiedPasskeys)]
	pub fn unverified_passkeys(
		steps: JsValue,
		#[wasm_bindgen(js_name = passkeyRecords)] passkey_records: JsValue,
	) -> Result<Vec<UnverifiedPasskey>, JsValue> {
		let packed_steps: Vec<PackedStep> = byte_arrays(&steps)
			.iter()
			.filter_map(|b| PackedStep::from_bytes(b).ok())
			.collect();

		let passkey_records = parse_passkey_records(&passkey_records);

		let unverified_passkeys =
			unverified_passkeys(&packed_steps, &passkey_records)
				.into_iter()
				.map(|p| UnverifiedPasskey {
					credential_id: p.credential_id,
					prf_input: p.prf_input,
				})
				.collect();

		Ok(unverified_passkeys)
	}

	/// Returns the hash of the last step
	#[wasm_bindgen(js_name = headHash)]
	pub fn head_hash(&self) -> Result<Uint8Array, JsValue> {
		let head_hash = self
			.inner
			.head_hash()
			.map_err(js_error)?
			.to_bytes()
			.map_err(|e| js_error(Error::from(e)))?;

		Ok(Uint8Array::from(head_hash.as_slice()))
	}

	/// Returns all steps in the chain
	#[wasm_bindgen(js_name = steps)]
	pub fn steps(&self) -> Result<Vec<Uint8Array>, JsValue> {
		let steps = self
			.inner
			.packed_steps()
			.iter()
			.map(|s| s.to_bytes().map(|bytes| Uint8Array::from(bytes.as_slice())))
			.collect::<Result<Vec<_>, _>>()
			.map_err(js_error)?;

		Ok(steps)
	}

	/// Returns the passkey records the steps list, to store next to the
	/// steps. After `create`, upload them with the first step.
	#[wasm_bindgen(js_name = passkeyRecords)]
	pub fn passkey_records(&self) -> Vec<Uint8Array> {
		self
			.inner
			.passkey_records()
			.iter()
			.map(|r| Uint8Array::from(r.to_bytes().as_slice()))
			.collect()
	}

	/// Creates the next step with a new passkey, and the new passkey's
	/// record. Does not append them to the chain: upload both, then pass them
	/// to `append`.
	#[wasm_bindgen(js_name = createNextStepAddingPasskey)]
	pub async fn create_next_step_adding_passkey(
		&self,
		#[wasm_bindgen(js_name = credentialId)] credential_id: Vec<u8>,
		#[wasm_bindgen(js_name = prfInput)] prf_input: Vec<u8>,
		#[wasm_bindgen(js_name = prfOutput)] prf_output: Vec<u8>,
	) -> Result<NewStep, JsValue> {
		let existing_signer = self.chain_signer()?.clone();
		let (passkey, unlocked) =
			Passkey::new(&self.crypto, credential_id, prf_input, &prf_output)
				.await
				.map_err(js_error)?;

		let (step, new_passkey_record) = create_next_step_adding_passkey(
			&self.crypto,
			&self.inner,
			passkey,
			existing_signer,
			unlocked.signer().clone(),
		)
		.await
		.map_err(js_error)?;

		Ok(NewStep {
			step: step.to_bytes().map_err(js_error)?,
			passkey_record: new_passkey_record.to_bytes(),
		})
	}

	/// Creates the next step removing a passkey.
	/// Does not append the step to the chain.
	#[wasm_bindgen(js_name = createNextStepRemovingPasskey)]
	pub async fn create_next_step_removing_passkey(
		&self,
		#[wasm_bindgen(js_name = credentialId)] credential_id: Vec<u8>,
	) -> Result<Uint8Array, JsValue> {
		let step = create_next_step_removing_passkey(
			&self.crypto,
			&self.inner,
			&credential_id,
			self.chain_signer()?.clone(),
		)
		.await
		.map_err(js_error)?;
		Ok(Uint8Array::from(
			step.to_bytes().map_err(js_error)?.as_slice(),
		))
	}

	/// Opens data after a passkey login. A reloaded chain has no passkey key,
	/// so use the session keys there.
	#[wasm_bindgen(js_name = decrypt)]
	pub async fn decrypt(
		&self,
		bytes: Vec<u8>,
		#[wasm_bindgen(js_name = externalAad)] external_aad: Vec<u8>,
	) -> Result<Vec<u8>, JsValue> {
		let Some(unlocked) = &self.unlocked else {
			return Err(js_error(Error::UnlockFailed(
				"a reloaded chain can't decrypt: use the session keys",
			)));
		};

		let decrypted = unlocked
			.decrypt(&self.crypto, &bytes, &external_aad)
			.await
			.map_err(js_error)?;

		Ok(decrypted)
	}
}

#[wasm_bindgen(getter_with_clone)]
pub struct TrustedPasskey {
	#[wasm_bindgen(readonly, js_name = credentialId)]
	pub credential_id: Vec<u8>,
	#[wasm_bindgen(readonly, js_name = recipientKey)]
	pub recipient_key: Vec<u8>,
	#[wasm_bindgen(readonly, js_name = prfInput)]
	pub prf_input: Vec<u8>,
}

#[wasm_bindgen(getter_with_clone)]
pub struct UnverifiedPasskey {
	#[wasm_bindgen(readonly, js_name = credentialId)]
	pub credential_id: Vec<u8>,
	#[wasm_bindgen(readonly, js_name = prfInput)]
	pub prf_input: Vec<u8>,
}

/// A step adding a passkey, and that passkey's record.
#[wasm_bindgen(getter_with_clone)]
pub struct NewStep {
	#[wasm_bindgen(readonly)]
	pub step: Vec<u8>,
	#[wasm_bindgen(readonly, js_name = passkeyRecord)]
	pub passkey_record: Vec<u8>,
}

/// Records come from the backend, so ones that can't be read are skipped:
/// only a record whose bytes match a hash a signed step lists is ever used.
fn parse_passkey_records(value: &JsValue) -> PasskeyRecords {
	byte_arrays(value)
		.iter()
		.filter_map(|b| PasskeyRecord::from_bytes(b).ok())
		.collect::<Vec<_>>()
		.into()
}
