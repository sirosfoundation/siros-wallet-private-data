use js_sys::Uint8Array;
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

	/// Lets a reloaded tab open data without a passkey,
	/// the private key stays here.
	#[wasm_bindgen(js_name = unwrapKey)]
	pub async fn unwrap_key(
		&self,
		#[wasm_bindgen(js_name = ephemeralPublic)] ephemeral_public: &[u8],
		#[wasm_bindgen(js_name = wrappedKey)] wrapped_key: &[u8],
	) -> Result<Vec<u8>, JsValue> {
		let crypto = web_crypto()?;

		let unwrapped_key = self
			.inner
			.unwrap_key(&crypto, ephemeral_public, wrapped_key)
			.await
			.map_err(js_error)?;

		Ok(unwrapped_key)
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

		Ok(SessionPermitData { inner: data })
	}

	/// Ignores expiry, so old objects keep working. Callers must still refuse an
	/// object naming an older step than one they've accepted.
	#[wasm_bindgen(js_name = verifyData)]
	pub async fn verify_data(
		&self,
		chain: &TrustedPasskeyChain,
		#[wasm_bindgen(js_name = stepHash)] step_hash: Vec<u8>,
		data: &[u8],
		signature: &[u8],
	) -> Result<SessionPermitData, JsValue> {
		let crypto = web_crypto()?;
		let step_hash = Hash::from_bytes(&step_hash)
			.map_err(|_| js_error(Error::InvalidInput("invalid step hash")))?;

		let result = verify(
			&crypto,
			chain.inner(),
			&self.inner,
			&step_hash,
			data,
			signature,
		)
		.await
		.map_err(js_error)?;

		Ok(SessionPermitData { inner: result })
	}

	/// The permit's ID. Leaves out the signature, which can change without the
	/// key.
	pub fn hash(&self) -> Result<Vec<u8>, JsValue> {
		self
			.inner
			.hash()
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

/// Wraps the content key for every passkey in the last step
/// and every valid permit. Invalid permits are skipped: the backend's
/// list may hold stale or forged ones.
#[wasm_bindgen(js_name = wrapKeyForAccountRecipients)]
pub async fn wrap_key_for_account_recipients(
	chain: &TrustedPasskeyChain,
	permits: Vec<Uint8Array>,
	#[wasm_bindgen(js_name = contentKey)] content_key: Vec<u8>,
) -> Result<WrappedKeys, JsValue> {
	let crypto = web_crypto()?;
	let clock = web_clock();

	let permits: Vec<Permit> = permits
		.iter()
		.filter_map(|bytes| Permit::from_bytes(&bytes.to_vec()).ok())
		.collect();

	let res = recipients::wrap_key_for_account_recipients(
		&crypto,
		&clock,
		chain.inner(),
		permits.as_slice(),
		content_key.as_slice(),
	)
	.await
	.map_err(js_error)?;

	let wrapped_passkeys = res
		.wrapped_passkeys
		.into_iter()
		.map(|passkey| WrappedPasskey {
			credential_id: passkey.credential_id,
			wrapped_key: passkey.wrapped_key,
		})
		.collect::<Vec<_>>();

	let wrapped_permits = res
		.wrapped_permits
		.into_iter()
		.map(|permit| {
			Ok(WrappedPermit {
				permit_hash: permit
					.permit_hash
					.to_bytes()
					.map_err(|e| js_error(Error::from(e)))?,
				wrapped_key: permit.wrapped_key,
			})
		})
		.collect::<Result<Vec<_>, JsValue>>()?;

	Ok(WrappedKeys {
		ephemeral_public_key: res.ephemeral_public_key,
		wrapped_passkeys,
		wrapped_permits,
	})
}

#[wasm_bindgen(getter_with_clone)]
pub struct WrappedKeys {
	#[wasm_bindgen(readonly, js_name = ephemeralPublicKey)]
	pub ephemeral_public_key: Vec<u8>,
	#[wasm_bindgen(readonly, js_name = wrappedPasskeys)]
	pub wrapped_passkeys: Vec<WrappedPasskey>,
	#[wasm_bindgen(readonly, js_name = wrappedPermits)]
	pub wrapped_permits: Vec<WrappedPermit>,
}

#[derive(Clone)]
#[wasm_bindgen(getter_with_clone)]
pub struct WrappedPasskey {
	#[wasm_bindgen(readonly, js_name = credentialId)]
	pub credential_id: Vec<u8>,
	#[wasm_bindgen(readonly, js_name = wrappedKey)]
	pub wrapped_key: Vec<u8>,
}

#[derive(Clone)]
#[wasm_bindgen(getter_with_clone)]
pub struct WrappedPermit {
	#[wasm_bindgen(readonly, js_name = permitHash)]
	pub permit_hash: Vec<u8>,
	#[wasm_bindgen(readonly, js_name = wrappedKey)]
	pub wrapped_key: Vec<u8>,
}
