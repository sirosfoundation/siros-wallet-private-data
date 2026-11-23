use js_sys::Uint8Array;
use siros_wallet_private_data::deps::crypto;
use siros_wallet_private_data::trusted_passkey_chain::{
	Chain, ChainSigner, DataSigner, Error, PackedStep, Passkey, create_chain,
	create_next_step_adding_passkey, create_next_step_removing_passkey,
	load_chain, reload_chain, unlock_passkey,
};
use wasm_bindgen::prelude::*;

use crate::crypto::WebCrypto;
use crate::utils::{byte_arrays, js_error, message};

#[wasm_bindgen]
pub struct TrustedPasskeyChain {
	inner: Chain,
	crypto: WebCrypto,
	chain_signer: Option<ChainSigner>,
	data_signer: Option<DataSigner>,
}

fn web_crypto() -> Result<WebCrypto, JsValue> {
	WebCrypto::new().map_err(|err| js_error(Error::Internal(message(&err))))
}

impl TrustedPasskeyChain {
	/// The chain signer. Only set after a passkey unlock, never on a restored
	/// chain.
	fn chain_signer(&self) -> Result<&ChainSigner, JsValue> {
		self.chain_signer.as_ref().ok_or_else(|| {
			js_error(Error::UnlockFailed(
				"changing the chain needs a passkey unlock",
			))
		})
	}

	/// The data signer. Set after a passkey unlock.
	fn data_signer(&self) -> Result<&DataSigner, JsValue> {
		self.data_signer.as_ref().ok_or_else(|| {
			js_error(Error::UnlockFailed("no data signing key, unlock first"))
		})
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
		let (passkey, signers, _) =
			Passkey::new(&crypto, credential_id, prf_input, &prf_output)
				.await
				.map_err(js_error)?;

		let (chain, _) =
			create_chain(&crypto, passkey.clone(), signers.chain().clone())
				.await
				.map_err(js_error)?;

		let created = Self {
			inner: chain,
			crypto,
			chain_signer: Some(signers.chain().clone()),
			data_signer: Some(signers.data().clone()),
		};

		Ok(created)
	}

	/// Loads a passkey trust chain from steps and keys
	pub async fn load(
		steps: JsValue,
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

		let remembered: Option<[u8; 32]> = match remembered {
			None => None,
			Some(bytes) => {
				Some(<[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
					js_error(Error::InvalidInput("remembered hash must be 32 bytes"))
				})?)
			}
		};

		let (current_passkey, current_signers, _current_ecdh_private_key) =
			unlock_passkey(&crypto, &packed_steps, &credential_id, &prf_output)
				.await
				.map_err(js_error)?;

		let chain = load_chain(
			&crypto,
			packed_steps,
			&credential_id,
			current_passkey.chain_signing_public_key(),
			remembered,
		)
		.await
		.map_err(js_error)?;

		let created = Self {
			inner: chain,
			crypto,
			chain_signer: Some(current_signers.chain().clone()),
			data_signer: Some(current_signers.data().clone()),
		};

		Ok(created)
	}

	/// Reloads a chain without a passkey unlock, from the step remembered
	/// at the last login. The result can't sign or change the chain.
	pub async fn reload(
		steps: JsValue,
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
		let remembered: [u8; 32] = remembered.try_into().map_err(|_| {
			js_error(Error::InvalidInput("remembered hash must be 32 bytes"))
		})?;

		let chain = reload_chain(&crypto, packed_steps, &credential_id, remembered)
			.await
			.map_err(js_error)?;

		Ok(Self {
			inner: chain,
			crypto,
			chain_signer: None,
			data_signer: None,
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
	pub async fn append(&mut self, step: Vec<u8>) -> Result<(), JsValue> {
		let packed_step = PackedStep::from_bytes(&step).map_err(js_error)?;
		self
			.inner
			.append(&self.crypto, packed_step)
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
				ecdh_public_key: p.ecdh_public_key().to_vec(),
			})
			.collect();

		Ok(trusted_passkeys)
	}
	/// Returns the hash of the last step
	#[wasm_bindgen(js_name = headHash)]
	pub fn head_hash(&self) -> Result<Uint8Array, JsValue> {
		let head_hash =
			Uint8Array::from(self.inner.head_hash().map_err(js_error)?.as_slice());

		Ok(head_hash)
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

	/// Signs data with this device's passkey under the last step
	pub async fn sign(&self, data: Vec<u8>) -> Result<DataSignature, JsValue> {
		let signed = self
			.inner
			.sign(&self.crypto, self.data_signer()?, &data)
			.await
			.map_err(js_error)?;

		Ok(DataSignature {
			signature: signed.signature,
			credential_id: signed.credential_id,
			step_hash: signed.step_hash.to_vec(),
		})
	}

	/// Verifies a signature with the signer's key from the named step
	pub async fn verify(
		&self,
		data: Vec<u8>,
		signature: Vec<u8>,
		#[wasm_bindgen(js_name = credentialId)] credential_id: Vec<u8>,
		#[wasm_bindgen(js_name = stepHash)] step_hash: Vec<u8>,
	) -> Result<bool, JsValue> {
		let step_hash =
			<[u8; 32]>::try_from(step_hash.as_slice()).map_err(|_| {
				js_error(Error::InvalidInput("step hash must be 32 bytes"))
			})?;
		self
			.inner
			.verify(&self.crypto, &data, &signature, &credential_id, &step_hash)
			.await
			.map_err(js_error)
	}

	/// Creates the next step with a new passkey.
	/// Does not append it to the chain.
	#[wasm_bindgen(js_name = createNextStepAddingPasskey)]
	pub async fn create_next_step_adding_passkey(
		&self,
		#[wasm_bindgen(js_name = credentialId)] credential_id: Vec<u8>,
		#[wasm_bindgen(js_name = prfInput)] prf_input: Vec<u8>,
		#[wasm_bindgen(js_name = prfOutput)] prf_output: Vec<u8>,
	) -> Result<Uint8Array, JsValue> {
		let existing_signer = self.chain_signer()?.clone();
		let (passkey, signers, _) =
			Passkey::new(&self.crypto, credential_id, prf_input, &prf_output)
				.await
				.map_err(js_error)?;

		let step = create_next_step_adding_passkey(
			&self.crypto,
			&self.inner,
			passkey,
			existing_signer,
			signers.chain().clone(),
		)
		.await
		.map_err(js_error)?;

		Ok(Uint8Array::from(
			step.to_bytes().map_err(js_error)?.as_slice(),
		))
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
}

#[wasm_bindgen(getter_with_clone)]
pub struct TrustedPasskey {
	#[wasm_bindgen(js_name = credentialId)]
	pub credential_id: Vec<u8>,
	#[wasm_bindgen(js_name = ecdhPublicKey)]
	pub ecdh_public_key: Vec<u8>,
}

#[wasm_bindgen(getter_with_clone)]
pub struct DataSignature {
	pub signature: Vec<u8>,
	#[wasm_bindgen(js_name = credentialId)]
	pub credential_id: Vec<u8>,
	#[wasm_bindgen(js_name = stepHash)]
	pub step_hash: Vec<u8>,
}

const ERROR_CODES_TS: &'static str = r#"
/**
 * The `code` on errors thrown by `TrustedPasskeyChain`.
 */
export type TrustedPasskeyChainErrorCode =
	| "rollback_detected"
	| "passkey_not_trusted"
	| "steps_rejected"
	| "invalid_step"
	| "unlock_failed"
	| "invalid_input"
	| "internal";
"#;

#[wasm_bindgen(typescript_custom_section)]
const ERROR_CODES: &'static str = ERROR_CODES_TS;

#[cfg(test)]
mod tests {
	use siros_wallet_private_data::resources::CoreError;

	use super::*;

	#[test]
	fn the_typescript_type_lists_every_error_code() {
		let errors = one_of_each_error();

		for error in &errors {
			let code = format!("\"{}\"", error.code());
			assert!(ERROR_CODES_TS.contains(&code), "{code} is missing");
		}
		assert_eq!(ERROR_CODES_TS.matches("| \"").count(), errors.len());
	}

	fn one_of_each_error() -> Vec<Error> {
		let errors = vec![
			Error::RollbackDetected,
			Error::PasskeyNotTrusted(""),
			Error::StepsRejected {
				rejected: 1,
				reason: Box::new(Error::InvalidStep("")),
			},
			Error::InvalidStep(""),
			Error::UnlockFailed(""),
			Error::InvalidInput(""),
			Error::Internal(String::new()),
		];
		for error in &errors {
			// No `_` arm: a new variant won't compile until it's added above.
			match error {
				Error::RollbackDetected
				| Error::PasskeyNotTrusted(_)
				| Error::StepsRejected { .. }
				| Error::InvalidStep(_)
				| Error::UnlockFailed(_)
				| Error::InvalidInput(_)
				| Error::Internal(_) => {}
			}
		}
		errors
	}
}
