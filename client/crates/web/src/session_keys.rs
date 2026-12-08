use js_sys::Uint8Array;
use siros_wallet_private_data::cose::keys::Key;
use siros_wallet_private_data::hash::Hash;
use siros_wallet_private_data::session_keys::{
	Error,
	keys::Keys,
	permit::{Permit, PermitData},
	recipients,
	signature::{sign, verify},
};

use wasm_bindgen::prelude::*;

use crate::{
	errors::js_error,
	utils::{web_clock, web_crypto, whole_seconds},
};

use crate::trusted_passkey_chain::TrustedPasskeyChain;

/// Kept only for the session, so a reload needs no passkey prompt.
#[wasm_bindgen]
pub struct SessionKeys {
	inner: Keys,
}

#[wasm_bindgen]
impl SessionKeys {
	/// Generate new session signing and ECDH key pairs.
	pub async fn generate() -> Result<Self, JsValue> {
		let crypto = web_crypto()?;

		let keys = Keys::generate(&crypto).await.map_err(js_error)?;

		Ok(Self { inner: keys })
	}

	/// Refuses anything that would let a stale or untrusted session write.
	#[wasm_bindgen(js_name = signData)]
	pub async fn sign_data(
		&self,
		chain: &TrustedPasskeyChain,
		permit: &SessionPermit,
		data: &[u8],
	) -> Result<DataSignature, JsValue> {
		let crypto = web_crypto()?;
		let clock = web_clock();
		let signature = sign(
			&crypto,
			&clock,
			chain.inner(),
			&self.inner,
			&permit.inner,
			data,
		)
		.await
		.map_err(js_error)?;

		Ok(DataSignature {
			signature: signature.signature,
			step_hash: signature
				.step_hash
				.to_bytes()
				.map_err(|e| js_error(Error::from(e)))?,
		})
	}

	/// Decrypt data that was locked for this session's key.
	#[wasm_bindgen(js_name = decrypt)]
	pub async fn decrypt(
		&self,
		bytes: &[u8],
		kid: &[u8],
		#[wasm_bindgen(js_name = externalAad)] external_aad: &[u8],
	) -> Result<Vec<u8>, JsValue> {
		let crypto = web_crypto()?;

		let res = self
			.inner
			.decrypt(&crypto, bytes, kid, external_aad)
			.await
			.map_err(js_error)?;

		Ok(res)
	}

	/// The session's signing key.
	#[wasm_bindgen(js_name = signingKey)]
	pub fn signing_key(&self) -> Result<Vec<u8>, JsValue> {
		Ok(
			self
				.inner
				.signing_key()
				.map_err(js_error)?
				.public()
				.bytes()
				.to_vec(),
		)
	}

	/// The session's recipient key.
	#[wasm_bindgen(js_name = recipientKey)]
	pub fn recipient_key(&self) -> Result<Vec<u8>, JsValue> {
		Ok(
			self
				.inner
				.recipient_key()
				.map_err(js_error)?
				.public()
				.bytes()
				.to_vec(),
		)
	}

	/// Serialize the session keys. Useful for storage.
	#[wasm_bindgen(js_name = toBytes)]
	pub fn to_bytes(&self) -> Result<Vec<u8>, JsValue> {
		self.inner.to_bytes().map_err(js_error)
	}

	/// Checks the private keys match, so a broken store fails here.
	#[wasm_bindgen(js_name = fromBytes)]
	pub async fn from_bytes(data: &[u8]) -> Result<Self, JsValue> {
		let crypto = web_crypto()?;
		let keys = Keys::from_bytes(&crypto, data).await.map_err(js_error)?;

		Ok(Self { inner: keys })
	}
}

/// Public: writers need it to encrypt to the session.
#[wasm_bindgen]
pub struct SessionPermit {
	inner: Permit,
}

#[wasm_bindgen]
impl SessionPermit {
	/// Needs a chain from a passkey login: the passkey's chain key signs it.
	pub async fn create(
		chain: &TrustedPasskeyChain,
		keys: &SessionKeys,
		#[wasm_bindgen(js_name = validForSecs)] valid_for_secs: f64,
	) -> Result<Self, JsValue> {
		let valid_for_secs =
			whole_seconds::<Error>(valid_for_secs).map_err(js_error)?;
		let crypto = web_crypto()?;
		let permit = Permit::create(
			&crypto,
			&web_clock(),
			chain.inner(),
			chain.chain_signer()?,
			&keys.inner,
			valid_for_secs,
		)
		.await
		.map_err(js_error)?;
		Ok(Self { inner: permit })
	}

	/// Ignores expiry, so old objects keep working.
	#[wasm_bindgen(js_name = verifySelf)]
	pub async fn verify_self(
		&self,
		chain: &TrustedPasskeyChain,
		#[wasm_bindgen(js_name = stepHash)] step_hash: Vec<u8>,
	) -> Result<SessionPermitData, JsValue> {
		let crypto = web_crypto()?;
		let step_hash = Hash::from_bytes(&step_hash)
			.map_err(|_| js_error(Error::InvalidInput("invalid step hash")))?;

		let data = self
			.inner
			.verify_self(&crypto, chain.inner(), &step_hash)
			.await
			.map_err(js_error)?;

		Ok(SessionPermitData {
			inner: data,
			step_hash,
		})
	}

	/// Ignores expiry, so old objects keep working. Callers must still refuse an
	/// object naming an older step than one they've accepted.
	#[wasm_bindgen(js_name = verifyData)]
	pub async fn verify_data(
		&self,
		chain: &TrustedPasskeyChain,
		data: &[u8],
		signature: &[u8],
	) -> Result<SessionPermitData, JsValue> {
		let crypto = web_crypto()?;

		let (permit_data, step_hash) =
			verify(&crypto, chain.inner(), &self.inner, signature, data)
				.await
				.map_err(js_error)?;

		Ok(SessionPermitData {
			inner: permit_data,
			step_hash,
		})
	}

	/// The permit's ID. Leaves out the signature, which can change without the
	/// key.
	pub fn hash(&self) -> Result<Vec<u8>, JsValue> {
		self
			.inner
			.hash()
			.map_err(|e| js_error(Error::from(e)))?
			.to_bytes()
			.map_err(|e| js_error(Error::from(e)))
	}

	/// Doesn't check the signature: use `verifySelf` too.
	pub fn matches(&self, keys: &SessionKeys) -> Result<bool, JsValue> {
		self.inner.matches(&keys.inner).map_err(js_error)
	}

	/// To CBOR bytes for storage and transport.
	#[wasm_bindgen(js_name = toBytes)]
	pub fn to_bytes(&self) -> Result<Vec<u8>, JsValue> {
		Ok(self.inner.to_bytes())
	}

	/// Unpack from CBOR bytes for use.
	#[wasm_bindgen(js_name = fromBytes)]
	pub fn from_bytes(data: &[u8]) -> Result<Self, JsValue> {
		let inner = Permit::from_bytes(data).map_err(js_error)?;
		Ok(Self { inner })
	}
}

/// What a session permit says. Only trust it once `verifySelf` returned it.
#[wasm_bindgen]
pub struct SessionPermitData {
	inner: PermitData,
	step_hash: Hash,
}

#[wasm_bindgen]
impl SessionPermitData {
	/// The passkey that signed the permit.
	#[wasm_bindgen(getter, js_name = credentialId)]
	pub fn credential_id(&self) -> Vec<u8> {
		self.inner.credential_id().to_vec()
	}

	/// The step hash.
	#[wasm_bindgen(getter, js_name = stepHash)]
	pub fn step_hash(&self) -> Result<Vec<u8>, JsValue> {
		self
			.step_hash
			.to_bytes()
			.map_err(|e| js_error(Error::from(e)))
	}

	/// The session's public signing key.
	#[wasm_bindgen(getter, js_name = publicSigningKey)]
	pub fn public_signing_key(&self) -> Vec<u8> {
		self.inner.signing_key().public().bytes().to_vec()
	}

	/// The session's public recipient key.
	#[wasm_bindgen(getter, js_name = publicRecipientKey)]
	pub fn public_recipient_key(&self) -> Vec<u8> {
		self.inner.recipient_key().public().bytes().to_vec()
	}

	/// Unix seconds. A number, not a bigint, to compare with `Date.now()`.
	#[wasm_bindgen(getter, js_name = expiresAt)]
	pub fn expires_at(&self) -> f64 {
		self.inner.expires_at() as f64
	}
}

/// Carries the step, since readers check the signature against it.
#[wasm_bindgen(getter_with_clone)]
pub struct DataSignature {
	pub signature: Vec<u8>,
	#[wasm_bindgen(js_name = stepHash)]
	pub step_hash: Vec<u8>,
}

/// Encrypt data for every passkey in the last step
/// and every valid permit. Invalid permits are skipped, since
/// the backend's list may hold stale or forged ones.
#[wasm_bindgen(js_name = encryptForAccountRecipients)]
pub async fn encrypt_for_account_recipients(
	chain: &TrustedPasskeyChain,
	permits: Vec<Uint8Array>,
	plaintext: Vec<u8>,
	#[wasm_bindgen(js_name = externalAad)] external_aad: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
	let crypto = web_crypto()?;
	let clock = web_clock();

	let permits: Vec<Permit> = permits
		.iter()
		.filter_map(|bytes| Permit::from_bytes(&bytes.to_vec()).ok())
		.collect();

	let res = recipients::encrypt_for_account_recipients(
		&crypto,
		&clock,
		chain.inner(),
		permits.as_slice(),
		plaintext.as_slice(),
		external_aad.as_slice(),
	)
	.await
	.map_err(js_error)?;

	Ok(res)
}
