use crate::algorithms::{Curve, EncryptAlg, HkdfHash, SignAlg};

type Result<T> = std::result::Result<T, CryptoError>;

/// PKCS#8 private key, uncompressed SEC1 public key.
pub struct RawKeyPair {
	pub private: Vec<u8>,
	pub public: Vec<u8>,
}

/// The crypto the wallet needs, supplied by the platform: Rust crates natively,
/// WebCrypto and CompressionStream in the browser.
#[allow(async_fn_in_trait)]
pub trait Crypto {
	async fn random(&self, len: usize) -> Result<Vec<u8>>;

	/// A random (version 4) UUID, for new ids in the private data.
	async fn random_uuid(&self) -> Result<uuid::Uuid> {
		let bytes: [u8; 16] = self.random(16).await?.try_into().map_err(|_| {
			CryptoError::Failed("random returned the wrong length".into())
		})?;
		Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
	}

	/// HKDF with hash, 32 bytes of output.
	async fn hkdf(
		&self,
		hash: HkdfHash,
		ikm: &[u8],
		salt: &[u8],
		info: &[u8],
	) -> Result<Vec<u8>>;

	/// With a fresh nonce of `alg.nonce_len()` bytes. Returns nonce ||
	/// ciphertext.
	async fn encrypt(
		&self,
		alg: EncryptAlg,
		key: &[u8],
		plaintext: &[u8],
		aad: &[u8],
	) -> Result<Vec<u8>>;

	/// Takes nonce || ciphertext.
	async fn decrypt(
		&self,
		alg: EncryptAlg,
		key: &[u8],
		sealed: &[u8],
		aad: &[u8],
	) -> Result<Vec<u8>>;

	async fn ecdh_generate(&self, curve: Curve) -> Result<RawKeyPair>;

	/// The shared secret: the x coordinate.
	async fn ecdh(
		&self,
		curve: Curve,
		private: &[u8],
		public: &[u8],
	) -> Result<Vec<u8>>;

	async fn sign_generate(&self, alg: SignAlg) -> Result<RawKeyPair>;

	/// For ECDSA, returns r || s.
	async fn sign(
		&self,
		alg: SignAlg,
		private: &[u8],
		data: &[u8],
	) -> Result<Vec<u8>>;

	/// False for a wrong or malformed signature; errors are for broken keys.
	async fn verify(
		&self,
		alg: SignAlg,
		public: &[u8],
		data: &[u8],
		signature: &[u8],
	) -> Result<bool>;

	/// AES-256-GCM with this device's own key, for data that never leaves it.
	async fn local_encrypt(
		&self,
		plaintext: &[u8],
		aad: &[u8],
	) -> Result<Vec<u8>>;

	async fn local_decrypt(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>>;

	/// Raw DEFLATE.
	async fn compress(&self, data: &[u8]) -> Result<Vec<u8>>;

	/// Must fail rather than produce more than `max` bytes.
	async fn decompress(&self, data: &[u8], max: usize) -> Result<Vec<u8>>;
}

/// Errors from a crypto backend.
#[derive(Debug, Clone, thiserror::Error)]
pub enum CryptoError {
	#[error("not implemented")]
	NotImplemented,
	#[error("{0}")]
	Failed(String),
}
