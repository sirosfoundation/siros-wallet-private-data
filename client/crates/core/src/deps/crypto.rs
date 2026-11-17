type Result<T> = std::result::Result<T, CryptoError>;

/// A P-256 key pair: PKCS#8 private key, uncompressed SEC1 public key.
pub struct KeyPair {
	pub private: Vec<u8>,
	pub public: Vec<u8>,
}

/// The crypto the wallet needs, supplied by the platform: Rust crates natively,
/// WebCrypto and CompressionStream in the browser.
#[allow(async_fn_in_trait)]
pub trait Crypto {
	async fn random(&self, len: usize) -> Result<Vec<u8>>;

	async fn sha256(&self, data: &[u8]) -> Result<Vec<u8>>;

	/// HKDF-SHA-256 with 32 bytes of output.
	async fn hkdf(&self, ikm: &[u8], salt: &[u8], info: &[u8])
	-> Result<Vec<u8>>;

	/// AES-256-GCM with a fresh 12-byte nonce. Returns nonce || ciphertext.
	async fn encrypt(
		&self,
		key: &[u8],
		plaintext: &[u8],
		aad: &[u8],
	) -> Result<Vec<u8>>;

	/// Takes nonce || ciphertext.
	async fn decrypt(
		&self,
		key: &[u8],
		sealed: &[u8],
		aad: &[u8],
	) -> Result<Vec<u8>>;

	/// AES-KW (RFC 3394) with a 256-bit key-encryption key.
	async fn wrap_key(&self, kek: &[u8], key: &[u8]) -> Result<Vec<u8>>;

	async fn unwrap_key(&self, kek: &[u8], wrapped: &[u8]) -> Result<Vec<u8>>;

	async fn ecdh_generate(&self) -> Result<KeyPair>;

	/// The shared secret: the x coordinate, 32 bytes.
	async fn ecdh(&self, private: &[u8], public: &[u8]) -> Result<Vec<u8>>;

	async fn sign_generate(&self) -> Result<KeyPair>;

	/// ECDSA with SHA-256. Returns r || s, 64 bytes.
	async fn sign(&self, private: &[u8], data: &[u8]) -> Result<Vec<u8>>;

	/// False for a wrong or malformed signature; errors are for broken keys.
	async fn verify(
		&self,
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
