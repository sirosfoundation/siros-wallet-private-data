use js_sys::Promise;
use js_sys::Uint8Array;
use siros_wallet_private_data::algorithms::Alg;
use siros_wallet_private_data::algorithms::Curve;
use siros_wallet_private_data::algorithms::EncryptAlg;
use siros_wallet_private_data::algorithms::SignAlg;
use siros_wallet_private_data::deps::crypto::Crypto;
use siros_wallet_private_data::deps::crypto::CryptoError;
use siros_wallet_private_data::deps::crypto::RawKeyPair;
use wasm_bindgen::prelude::*;

use crate::utils::bytes;
use crate::utils::key_pair;
use crate::utils::resolve;

type Result<T> = std::result::Result<T, CryptoError>;

#[wasm_bindgen(module = "/js/web-crypto.js")]
extern "C" {
	pub type WebCrypto;

	#[wasm_bindgen(constructor, catch)]
	pub(crate) fn new() -> std::result::Result<WebCrypto, JsValue>;

	#[wasm_bindgen(method, js_name = random)]
	fn js_random(this: &WebCrypto, length: f64) -> Promise;
	#[wasm_bindgen(method, js_name = sha256)]
	fn js_sha256(this: &WebCrypto, data: Uint8Array) -> Promise;
	#[wasm_bindgen(method, js_name = hkdf)]
	fn js_hkdf(
		this: &WebCrypto,
		ikm: Uint8Array,
		salt: Uint8Array,
		info: Uint8Array,
	) -> Promise;
	#[wasm_bindgen(method, js_name = encrypt)]
	fn js_encrypt(
		this: &WebCrypto,
		alg: f64,
		key: Uint8Array,
		plaintext: Uint8Array,
		aad: Uint8Array,
	) -> Promise;
	#[wasm_bindgen(method, js_name = decrypt)]
	fn js_decrypt(
		this: &WebCrypto,
		alg: f64,
		key: Uint8Array,
		sealed: Uint8Array,
		aad: Uint8Array,
	) -> Promise;
	#[wasm_bindgen(method, js_name = wrapKey)]
	fn js_wrap_key(this: &WebCrypto, kek: Uint8Array, key: Uint8Array)
	-> Promise;
	#[wasm_bindgen(method, js_name = unwrapKey)]
	fn js_unwrap_key(
		this: &WebCrypto,
		kek: Uint8Array,
		wrapped: Uint8Array,
	) -> Promise;
	#[wasm_bindgen(method, js_name = ecdhGenerate)]
	fn js_ecdh_generate(this: &WebCrypto, curve: f64) -> Promise;
	#[wasm_bindgen(method, js_name = ecdh)]
	fn js_ecdh(
		this: &WebCrypto,
		curve: f64,
		private: Uint8Array,
		public: Uint8Array,
	) -> Promise;
	#[wasm_bindgen(method, js_name = signGenerate)]
	fn js_sign_generate(this: &WebCrypto, alg: f64) -> Promise;
	#[wasm_bindgen(method, js_name = sign)]
	fn js_sign(
		this: &WebCrypto,
		alg: f64,
		private: Uint8Array,
		data: Uint8Array,
	) -> Promise;
	#[wasm_bindgen(method, js_name = verify)]
	fn js_verify(
		this: &WebCrypto,
		alg: f64,
		public: Uint8Array,
		data: Uint8Array,
		signature: Uint8Array,
	) -> Promise;
	#[wasm_bindgen(method, js_name = localEncrypt)]
	fn js_local_encrypt(
		this: &WebCrypto,
		plaintext: Uint8Array,
		aad: Uint8Array,
	) -> Promise;
	#[wasm_bindgen(method, js_name = localDecrypt)]
	fn js_local_decrypt(
		this: &WebCrypto,
		sealed: Uint8Array,
		aad: Uint8Array,
	) -> Promise;
	#[wasm_bindgen(method, js_name = compress)]
	fn js_compress(this: &WebCrypto, data: Uint8Array) -> Promise;
	#[wasm_bindgen(method, js_name = decompress)]
	fn js_decompress(
		this: &WebCrypto,
		data: Uint8Array,
		max_bytes: f64,
	) -> Promise;
}

impl Crypto for WebCrypto {
	async fn random(&self, len: usize) -> Result<Vec<u8>> {
		bytes(self.js_random(len as f64)).await
	}

	async fn sha256(&self, data: &[u8]) -> Result<Vec<u8>> {
		bytes(self.js_sha256(data.into())).await
	}

	async fn hkdf(
		&self,
		ikm: &[u8],
		salt: &[u8],
		info: &[u8],
	) -> Result<Vec<u8>> {
		bytes(self.js_hkdf(ikm.into(), salt.into(), info.into())).await
	}

	async fn encrypt(
		&self,
		alg: EncryptAlg,
		key: &[u8],
		plaintext: &[u8],
		aad: &[u8],
	) -> Result<Vec<u8>> {
		bytes(self.js_encrypt(
			iana(alg.to_iana() as i64),
			key.into(),
			plaintext.into(),
			aad.into(),
		))
		.await
	}

	async fn decrypt(
		&self,
		alg: EncryptAlg,
		key: &[u8],
		sealed: &[u8],
		aad: &[u8],
	) -> Result<Vec<u8>> {
		bytes(self.js_decrypt(
			iana(alg.to_iana() as i64),
			key.into(),
			sealed.into(),
			aad.into(),
		))
		.await
	}

	async fn wrap_key(&self, kek: &[u8], key: &[u8]) -> Result<Vec<u8>> {
		bytes(self.js_wrap_key(kek.into(), key.into())).await
	}

	async fn unwrap_key(&self, kek: &[u8], wrapped: &[u8]) -> Result<Vec<u8>> {
		bytes(self.js_unwrap_key(kek.into(), wrapped.into())).await
	}

	async fn ecdh_generate(&self, curve: Curve) -> Result<RawKeyPair> {
		key_pair(self.js_ecdh_generate(iana(curve.to_iana() as i64))).await
	}

	async fn ecdh(
		&self,
		curve: Curve,
		private: &[u8],
		public: &[u8],
	) -> Result<Vec<u8>> {
		bytes(self.js_ecdh(
			iana(curve.to_iana() as i64),
			private.into(),
			public.into(),
		))
		.await
	}

	async fn sign_generate(&self, alg: SignAlg) -> Result<RawKeyPair> {
		key_pair(self.js_sign_generate(iana(alg.to_iana() as i64))).await
	}

	async fn sign(
		&self,
		alg: SignAlg,
		private: &[u8],
		data: &[u8],
	) -> Result<Vec<u8>> {
		bytes(self.js_sign(iana(alg.to_iana() as i64), private.into(), data.into()))
			.await
	}

	async fn verify(
		&self,
		alg: SignAlg,
		public: &[u8],
		data: &[u8],
		signature: &[u8],
	) -> Result<bool> {
		let value = resolve(self.js_verify(
			iana(alg.to_iana() as i64),
			public.into(),
			data.into(),
			signature.into(),
		))
		.await?;
		Ok(value.as_bool().unwrap_or(false))
	}

	async fn local_encrypt(
		&self,
		plaintext: &[u8],
		aad: &[u8],
	) -> Result<Vec<u8>> {
		bytes(self.js_local_encrypt(plaintext.into(), aad.into())).await
	}

	async fn local_decrypt(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
		bytes(self.js_local_decrypt(sealed.into(), aad.into())).await
	}

	async fn compress(&self, data: &[u8]) -> Result<Vec<u8>> {
		bytes(self.js_compress(data.into())).await
	}

	async fn decompress(&self, data: &[u8], max: usize) -> Result<Vec<u8>> {
		bytes(self.js_decompress(data.into(), max as f64)).await
	}
}

fn iana(id: i64) -> f64 {
	id as f64
}
