use coset::{
	CborSerializable, CoseEncrypt0, CoseEncrypt0Builder, CoseKdfContextBuilder,
	EncryptionContext, HeaderBuilder, ProtectedHeader, SuppPubInfo,
	enc_structure_data,
};

use crate::{
	cose::{
		resources::{CoseError, EncryptAlg, KeyAgreementAlg, Result, Typ},
		utils::{check_encrypt_alg, check_typ, protected},
	},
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
	alg: EncryptAlg,
	typ: Typ,
	key: &[u8],
	plaintext: &[u8],
	external_aad: &[u8],
) -> Result<Vec<u8>> {
	if key.len() != alg.key_len() {
		return Err(CoseError::Invalid("key and alg length mismatch"));
	}

	let protected_header = protected(typ, Some(alg.to_iana()), vec![]);

	let aad = enc_structure_data(
		EncryptionContext::CoseEncrypt0,
		ProtectedHeader {
			original_data: None,
			header: protected_header.clone(),
		},
		external_aad,
	);

	// TODO: add alg to encrypt method...
	let encrypted = crypto.encrypt(key, plaintext, &aad).await?;

	let (nonce, ciphertext) = encrypted
		.split_at_checked(alg.nonce_len())
		.ok_or(CoseError::Invalid("encrypt returned too few bytes"))?;

	let builder = CoseEncrypt0Builder::new()
		.protected(protected_header)
		.unprotected(HeaderBuilder::new().iv(nonce.to_vec()).build())
		.ciphertext(ciphertext.to_vec());

	let result = builder
		.build()
		.to_vec()
		.map_err(|_| CoseError::Invalid("failed building encrypt0"))?;

	Ok(result)
}

pub async fn decrypt0<C: Crypto>(
	crypto: &C,
	bytes: &[u8],
	typ: Typ,
	key: &[u8],
	external_aad: &[u8],
) -> Result<Vec<u8>> {
	let cose_encrypt0 = CoseEncrypt0::from_slice(bytes)
		.map_err(|_| CoseError::Invalid("not a COSE_Encrypt0"))?;

	check_typ(&cose_encrypt0.protected.header, typ)?;
	let alg = check_encrypt_alg(&cose_encrypt0.protected.header)?;

	if key.len() != alg.key_len() {
		return Err(CoseError::Invalid("key and alg length mismatch"));
	}

	let iv = &cose_encrypt0.unprotected.iv;
	if iv.len() != alg.nonce_len() {
		return Err(CoseError::Invalid("wrong nonce length"));
	}

	let aad = enc_structure_data(
		EncryptionContext::CoseEncrypt0,
		cose_encrypt0.protected.clone(),
		external_aad,
	);

	let ciphertext = cose_encrypt0
		.ciphertext
		.as_ref()
		.ok_or(CoseError::Invalid("missing ciphertext"))?;
	let sealed = [iv.as_slice(), ciphertext].concat();

	let decrypted = crypto
		// TODO: add alg to encrypt method...
		.decrypt(key, &sealed, &aad)
		.await
		.map_err(|_| CoseError::DecryptFailed)?;

	Ok(decrypted)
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
pub(super) async fn kek<C: Crypto>(
	crypto: &C,
	alg: KeyAgreementAlg,
	ecdh_secret: &[u8],
	recipient_protected: &ProtectedHeader,
) -> Result<Vec<u8>> {
	let context = CoseKdfContextBuilder::new()
		.algorithm(alg.wrap_alg())
		.supp_pub_info(SuppPubInfo {
			key_data_length: (alg.kek_len() * 8) as u64,
			protected: recipient_protected.clone(),
			other: None,
		})
		.build()
		.to_vec()
		.map_err(|_| CoseError::Invalid("encode failed"))?;

	let kek = crypto.hkdf(ecdh_secret, &[], &context).await?;

	if kek.len() != alg.kek_len() {
		return Err(CoseError::Invalid("wrong kek length"));
	}

	Ok(kek)
}
