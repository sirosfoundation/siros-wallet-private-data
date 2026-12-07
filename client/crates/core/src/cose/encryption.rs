use crate::{
	cose::resources::{Result, Typ},
	deps::crypto::Crypto,
};

/// One recipient of a `COSE_Encrypt`. `kid` is the credential ID or the
/// permit hash.
pub struct Recipient<'a> {
	pub kid: &'a [u8],
	pub public_key: &'a [u8],
}

pub async fn encrypt0<C: Crypto>(
	crypto: &C,
	typ: Typ,
	key: &[u8],
	plaintext: &[u8],
	external_aad: &[u8],
) -> Result<Vec<u8>> {
	todo!()
}

pub async fn decrypt0<C: Crypto>(
	crypto: &C,
	bytes: &[u8],
	typ: Typ,
	key: &[u8],
	external_aad: &[u8],
) -> Result<Vec<u8>> {
	todo!()
}

/// Each recipient gets its own throwaway key, so a KEM can replace ECDH later.
pub async fn encrypt<C: Crypto>(
	crypto: &C,
	typ: Typ,
	recipients: &[Recipient<'_>],
	plaintext: &[u8],
	external_aad: &[u8],
) -> Result<Vec<u8>> {
	todo!()
}

pub async fn decrypt<C: Crypto>(
	crypto: &C,
	bytes: &[u8],
	typ: Typ,
	kid: &[u8],
	private_key: &[u8],
	external_aad: &[u8],
) -> Result<Vec<u8>> {
	todo!()
}

/// ECDH-ES + A256KW (RFC 9053 §5): HKDF-SHA-256 over the shared secret, with
/// a `COSE_KDF_Context` that binds the recipient's protected header.
async fn kek<C: Crypto>(
	crypto: &C,
	ecdh_secret: &[u8],
	recipient_protected: &[u8],
) -> Result<Vec<u8>> {
	todo!()
}
