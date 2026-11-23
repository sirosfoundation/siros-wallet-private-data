use siros_wallet_private_data::session_keys::{
	Error,
	keys::Keys,
	permit::{Permit, PermitData},
};

use wasm_bindgen::prelude::*;

use crate::{
	errors::js_error,
	utils::{web_clock, web_crypto, whole_seconds},
};

use crate::trusted_passkey_chain::TrustedPasskeyChain;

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

	/// The session's signing key.
	#[wasm_bindgen(js_name = signingPublicKey)]
	pub fn signing_public_key(&self) -> Vec<u8> {
		self.inner.signing_public_key().to_vec()
	}

	/// The session's ECDH key.
	#[wasm_bindgen(js_name = ecdhPublicKey)]
	pub fn ecdh_public_key(&self) -> Vec<u8> {
		self.inner.ecdh_public_key().to_vec()
	}

	/// Serialize the session keys. Useful for storage.
	#[wasm_bindgen(js_name = toBytes)]
	pub fn to_bytes(&self) -> Result<Vec<u8>, JsValue> {
		self.inner.to_bytes().map_err(js_error)
	}

	/// Deserialize and validates session keys. Errors if invalid.
	#[wasm_bindgen(js_name = fromBytes)]
	pub async fn from_bytes(data: &[u8]) -> Result<Self, JsValue> {
		let crypto = web_crypto()?;
		let keys = Keys::from_bytes(&crypto, data).await.map_err(js_error)?;

		Ok(Self { inner: keys })
	}
}

#[wasm_bindgen]
pub struct SessionPermit {
	inner: Permit,
}

#[wasm_bindgen]
impl SessionPermit {
	/// Creates a permit for `keys`, signed by this device's passkey. `chain`
	/// must come from `create` or `load` (a passkey login), not `reload`.
	/// `validForSecs` is a whole number of seconds.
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

	/// Checks the permit against the chain step an object names: that step must
	/// list the passkey, and the passkey must have signed the permit. Doesn't
	/// check expiry, so old objects keep working.
	#[wasm_bindgen(js_name = verifySelf)]
	pub async fn verify_self(
		&self,
		chain: &TrustedPasskeyChain,
		#[wasm_bindgen(js_name = stepHash)] step_hash: Vec<u8>,
	) -> Result<SessionPermitData, JsValue> {
		let crypto = web_crypto()?;
		let step_hash =
			<[u8; 32]>::try_from(step_hash.as_slice()).map_err(|_| {
				js_error(Error::InvalidInput("step hash must be 32 bytes"))
			})?;

		let data = self
			.inner
			.verify_self(&crypto, chain.inner(), &step_hash)
			.await
			.map_err(js_error)?;

		Ok(SessionPermitData { inner: data })
	}

	/// The permit's ID: SHA-256 of its data. Object headers tag each session's
	/// wrapped CEK with it. The signature is left out, since an ECDSA signature
	/// can be changed without the key and would change the ID.
	pub fn hash(&self) -> Vec<u8> {
		self.inner.hash().to_vec()
	}

	/// Whether this permit is for `keys`.
	pub fn matches(&self, keys: &SessionKeys) -> Result<bool, JsValue> {
		self.inner.matches(&keys.inner).map_err(js_error)
	}

	/// To CBOR bytes for storage and transport.
	#[wasm_bindgen(js_name = toBytes)]
	pub fn to_bytes(&self) -> Result<Vec<u8>, JsValue> {
		self.inner.to_bytes().map_err(js_error)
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
}

#[wasm_bindgen]
impl SessionPermitData {
	/// The passkey that signed the permit.
	#[wasm_bindgen(getter, js_name = credentialId)]
	pub fn credential_id(&self) -> Vec<u8> {
		self.inner.credential_id().to_vec()
	}

	/// The session's public signing key.
	#[wasm_bindgen(getter, js_name = signingPublicKey)]
	pub fn signing_public_key(&self) -> Vec<u8> {
		self.inner.signing_public_key().to_vec()
	}

	/// The session's public ECDH key.
	#[wasm_bindgen(getter, js_name = ecdhPublicKey)]
	pub fn ecdh_public_key(&self) -> Vec<u8> {
		self.inner.ecdh_public_key().to_vec()
	}

	/// Unix time in seconds after which writers stop using the permit. A JS
	/// number: exact up to `Number.MAX_SAFE_INTEGER`, far past any real expiry.
	#[wasm_bindgen(getter, js_name = expiresAt)]
	pub fn expires_at(&self) -> f64 {
		self.inner.expires_at() as f64
	}
}
