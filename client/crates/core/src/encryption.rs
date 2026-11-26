use crate::deps::crypto::{Crypto, CryptoError};

/// ============================================================================
/// General purpose encryption helpers. For now we return explicit errors
/// in Result rather than try to make it fancy.
/// ============================================================================

/// Wraps an encryption key with a known public key and ephemeral private key.
pub async fn wrap_key<C: Crypto>(
	crypto: &C,
	ecdh_public: &[u8],
	ephemeral_private: &[u8],
	key: &[u8],
) -> Result<Vec<u8>, CryptoError> {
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
) -> Result<Vec<u8>, CryptoError> {
	let kek = crypto.ecdh(ecdh_private, ephemeral_public).await?;
	let unwrapped_key = crypto.unwrap_key(&kek, wrapped_key).await?;

	Ok(unwrapped_key)
}
