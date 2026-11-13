use anyhow::Result;
use js_sys::Promise;
use js_sys::Uint8Array;
use siros_wallet_private_data::deps::crypto::Crypto;
use siros_wallet_private_data::deps::crypto::KeyPair;
use wasm_bindgen::prelude::*;

use crate::utils::bytes;
use crate::utils::key_pair;
use crate::utils::resolve;

// Keep in sync with the extern block below.
#[wasm_bindgen(typescript_custom_section)]
const WEB_CRYPTO_TS: &'static str = r#"
/**
 * A P-256 key pair: PKCS#8 private key, uncompressed SEC1 public key.
 */
export interface WebCryptoKeyPair {
	private: Uint8Array;
	public: Uint8Array;
}

export interface WebCrypto {
	random(length: number): Promise<Uint8Array>;
	sha256(data: Uint8Array): Promise<Uint8Array>;
	/**
	 * HKDF-SHA-256 with 32 bytes of output.
	 */
	hkdf(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array): Promise<Uint8Array>;
	/**
	 * AES-256-GCM with a fresh 12-byte nonce. Returns nonce || ciphertext.
	 */
	encrypt(key: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
	/**
	 * Takes nonce || ciphertext.
	 */
	decrypt(key: Uint8Array, sealed: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
	/**
	 * AES-KW (RFC 3394) with a 256-bit key-encryption key.
	 */
	wrapKey(kek: Uint8Array, key: Uint8Array): Promise<Uint8Array>;
	unwrapKey(kek: Uint8Array, wrapped: Uint8Array): Promise<Uint8Array>;
	ecdhGenerate(): Promise<WebCryptoKeyPair>;
	/**
	 * The shared secret: the x coordinate, 32 bytes.
	 */
	ecdh(privateKey: Uint8Array, publicKey: Uint8Array): Promise<Uint8Array>;
	signGenerate(): Promise<WebCryptoKeyPair>;
	/**
	 * ECDSA with SHA-256. Returns r || s, 64 bytes.
	 */
	sign(privateKey: Uint8Array, data: Uint8Array): Promise<Uint8Array>;
	/**
	 * Resolves false for a wrong or malformed signature; rejects only for broken keys.
	 */
	verify(publicKey: Uint8Array, data: Uint8Array, signature: Uint8Array): Promise<boolean>;
	/**
	 * AES-256-GCM with this device's own key, for data that never leaves it.
	 */
	localEncrypt(plaintext: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
	localDecrypt(sealed: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
	/**
	 * Raw DEFLATE.
	 */
	compress(data: Uint8Array): Promise<Uint8Array>;
	/**
	 * Must reject rather than produce more than maxBytes bytes.
	 */
	decompress(data: Uint8Array, maxBytes: number): Promise<Uint8Array>;
}
"#;

#[wasm_bindgen]
extern "C" {
	#[wasm_bindgen(typescript_type = "WebCrypto")]
	pub type WebCrypto;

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
		key: Uint8Array,
		plaintext: Uint8Array,
		aad: Uint8Array,
	) -> Promise;
	#[wasm_bindgen(method, js_name = decrypt)]
	fn js_decrypt(
		this: &WebCrypto,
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
	fn js_ecdh_generate(this: &WebCrypto) -> Promise;
	#[wasm_bindgen(method, js_name = ecdh)]
	fn js_ecdh(
		this: &WebCrypto,
		private: Uint8Array,
		public: Uint8Array,
	) -> Promise;
	#[wasm_bindgen(method, js_name = signGenerate)]
	fn js_sign_generate(this: &WebCrypto) -> Promise;
	#[wasm_bindgen(method, js_name = sign)]
	fn js_sign(
		this: &WebCrypto,
		private: Uint8Array,
		data: Uint8Array,
	) -> Promise;
	#[wasm_bindgen(method, js_name = verify)]
	fn js_verify(
		this: &WebCrypto,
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
		key: &[u8],
		plaintext: &[u8],
		aad: &[u8],
	) -> Result<Vec<u8>> {
		bytes(self.js_encrypt(key.into(), plaintext.into(), aad.into())).await
	}

	async fn decrypt(
		&self,
		key: &[u8],
		sealed: &[u8],
		aad: &[u8],
	) -> Result<Vec<u8>> {
		bytes(self.js_decrypt(key.into(), sealed.into(), aad.into())).await
	}

	async fn wrap_key(&self, kek: &[u8], key: &[u8]) -> Result<Vec<u8>> {
		bytes(self.js_wrap_key(kek.into(), key.into())).await
	}

	async fn unwrap_key(&self, kek: &[u8], wrapped: &[u8]) -> Result<Vec<u8>> {
		bytes(self.js_unwrap_key(kek.into(), wrapped.into())).await
	}

	async fn ecdh_generate(&self) -> Result<KeyPair> {
		key_pair(self.js_ecdh_generate()).await
	}

	async fn ecdh(&self, private: &[u8], public: &[u8]) -> Result<Vec<u8>> {
		bytes(self.js_ecdh(private.into(), public.into())).await
	}

	async fn sign_generate(&self) -> Result<KeyPair> {
		key_pair(self.js_sign_generate()).await
	}

	async fn sign(&self, private: &[u8], data: &[u8]) -> Result<Vec<u8>> {
		bytes(self.js_sign(private.into(), data.into())).await
	}

	async fn verify(
		&self,
		public: &[u8],
		data: &[u8],
		signature: &[u8],
	) -> Result<bool> {
		let value =
			resolve(self.js_verify(public.into(), data.into(), signature.into()))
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
