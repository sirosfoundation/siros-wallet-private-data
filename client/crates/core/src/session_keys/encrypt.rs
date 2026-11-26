use crate::{deps::crypto::Crypto, session_keys::resources::Result};

/// Wraps an encryption key with a known private key and ephemeral public key.
pub async fn wrap_key<C: Crypto>(
	crypto: &C,
	ecdh_public: &[u8],
	ephemeral_private: &[u8],
	key: &[u8],
) -> Result<Vec<u8>> {
	let kek = crypto.ecdh(ephemeral_private, ecdh_public).await?;
	let wrapped_key = crypto.wrap_key(&kek, key).await?;

	Ok(wrapped_key)
}

/// Unwraps an encryption key with a known private key
/// and ephemeral public key.
pub async fn unwrap_key<C: Crypto>(
	crypto: &C,
	ecdh_private: &[u8],
	ephemeral_public: &[u8],
	wrapped_key: &[u8],
) -> Result<Vec<u8>> {
	let kek = crypto.ecdh(ecdh_private, ephemeral_public).await?;
	let unwrapped_key = crypto.unwrap_key(&kek, wrapped_key).await?;

	Ok(unwrapped_key)
}
