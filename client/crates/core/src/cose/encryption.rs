use coset::{
	AsCborValue, CborSerializable, CoseEncrypt, CoseEncrypt0,
	CoseEncrypt0Builder, CoseEncryptBuilder, CoseKdfContextBuilder, CoseKey,
	CoseRecipient, CoseRecipientBuilder, EncryptionContext, HeaderBuilder,
	ProtectedHeader, SuppPubInfo, TaggedCborSerializable, enc_structure_data,
	iana,
};

use crate::{
	algorithms::{Alg, EncryptAlg, HkdfHash, KeyAgreementAlg},
	cose::{
		keys::{Key, PublicKey, RecipientKey, ec2_from_cose_key, ec2_to_cose_key},
		resources::{CoseError, Result, Typ},
		utils::{
			check_encrypt_alg, check_key_agreement_alg, check_typ, header_value,
			protected,
		},
	},
	deps::crypto::Crypto,
};

/// One recipient of a `COSE_Encrypt`. `kid` is the credential ID or the
/// permit hash.
pub struct Recipient<'a> {
	pub kid: &'a [u8],
	pub key: &'a RecipientKey,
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

	let encrypted = crypto.encrypt(alg, key, plaintext, &aad).await?;

	let (nonce, ciphertext) = encrypted
		.split_at_checked(alg.nonce_len())
		.ok_or(CoseError::Invalid("encrypt returned too few bytes"))?;

	let unprotected_header = HeaderBuilder::new().iv(nonce.to_vec()).build();

	let builder = CoseEncrypt0Builder::new()
		.protected(protected_header)
		.unprotected(unprotected_header)
		.ciphertext(ciphertext.to_vec());

	let result = builder
		.build()
		.to_tagged_vec()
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
	let cose_encrypt0 = CoseEncrypt0::from_tagged_slice(bytes)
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
		.decrypt(alg, key, &sealed, &aad)
		.await
		.map_err(|_| CoseError::DecryptFailed)?;

	Ok(decrypted)
}

/// Each recipient gets its own throwaway key, so a KEM can replace ECDH later.
pub async fn encrypt<C: Crypto>(
	crypto: &C,
	alg: EncryptAlg,
	typ: Typ,
	recipients: &[Recipient<'_>],
	plaintext: &[u8],
	external_aad: &[u8],
) -> Result<Vec<u8>> {
	if recipients.is_empty() {
		return Err(CoseError::Invalid("no recipients"));
	}

	let cek = crypto.random(alg.key_len()).await?;

	let protected_header = protected(typ, Some(alg.to_iana()), vec![]);

	let aad = enc_structure_data(
		EncryptionContext::CoseEncrypt,
		ProtectedHeader {
			original_data: None,
			header: protected_header.clone(),
		},
		external_aad,
	);

	let encrypted = crypto.encrypt(alg, &cek, plaintext, &aad).await?;

	let (nonce, ciphertext) = encrypted
		.split_at_checked(alg.nonce_len())
		.ok_or(CoseError::Invalid("encrypt returned too few bytes"))?;

	let unprotected_header = HeaderBuilder::new().iv(nonce.to_vec()).build();

	let mut builder = CoseEncryptBuilder::new()
		.protected(protected_header)
		.unprotected(unprotected_header)
		.ciphertext(ciphertext.to_vec());

	for recipient in recipients {
		let recip = recipient_entry(crypto, recipient, &cek).await?;

		builder = builder.add_recipient(recip);
	}

	builder
		.build()
		.to_tagged_vec()
		.map_err(|_| CoseError::Invalid("encode failed"))
}

pub async fn decrypt<C: Crypto>(
	crypto: &C,
	bytes: &[u8],
	typ: Typ,
	kid: &[u8],
	private_key: &[u8],
	external_aad: &[u8],
) -> Result<Vec<u8>> {
	let cose_encrypt = CoseEncrypt::from_tagged_slice(bytes)
		.map_err(|_| CoseError::Invalid("not a COSE_Encrypt"))?;

	check_typ(&cose_encrypt.protected.header, typ)?;
	let alg = check_encrypt_alg(&cose_encrypt.protected.header)?;

	let recipient = cose_encrypt
		.recipients
		.iter()
		.find(|r| r.unprotected.key_id == kid)
		.ok_or(CoseError::NoRecipient)?;

	let key_alg = check_key_agreement_alg(&recipient.protected.header)?;

	let unprotected_header_value = header_value(
		&recipient.unprotected,
		iana::HeaderAlgorithmParameter::EphemeralKey as i64,
	)
	.ok_or(CoseError::Invalid("missing ephemeral key"))?;

	let cose_key = CoseKey::from_cbor_value(unprotected_header_value.clone())
		.map_err(|_| CoseError::Invalid("bad cose key"))?;

	let PublicKey::Ec2(curve, public) = ec2_from_cose_key(&cose_key)?;

	let secret = crypto
		.ecdh(curve, private_key, &public)
		.await
		.map_err(|_| CoseError::Invalid("bad ephemeral key"))?;

	let kek = kek(crypto, key_alg, &secret, &recipient.protected).await?;

	let Some(wrapped_key) = &recipient.ciphertext else {
		return Err(CoseError::Invalid("missing wrapped key"));
	};

	let cek = crypto
		.unwrap_key(&kek, wrapped_key)
		.await
		.map_err(|_| CoseError::DecryptFailed)?;

	if cek.len() != alg.key_len() {
		return Err(CoseError::Invalid("wrong cek length"));
	}

	let iv = &cose_encrypt.unprotected.iv;
	if iv.len() != alg.nonce_len() {
		return Err(CoseError::Invalid("wrong nonce length"));
	}

	let aad = enc_structure_data(
		EncryptionContext::CoseEncrypt,
		cose_encrypt.protected.clone(),
		external_aad,
	);

	let ciphertext = cose_encrypt
		.ciphertext
		.as_ref()
		.ok_or(CoseError::Invalid("missing ciphertext"))?;
	let sealed = [iv.as_slice(), ciphertext].concat();

	let decrypted = crypto
		.decrypt(alg, &cek, &sealed, &aad)
		.await
		.map_err(|_| CoseError::DecryptFailed)?;

	Ok(decrypted)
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

	let kek = crypto
		.hkdf(HkdfHash::Sha256, ecdh_secret, &[], &context)
		.await?;

	if kek.len() != alg.kek_len() {
		return Err(CoseError::Invalid("wrong kek length"));
	}

	Ok(kek)
}

async fn recipient_entry<C: Crypto>(
	crypto: &C,
	recipient: &Recipient<'_>,
	cek: &[u8],
) -> Result<CoseRecipient> {
	let key_alg = recipient.key.alg();
	let (curve, public) = match recipient.key.public() {
		PublicKey::Ec2(c, p) => (c, p),
		_ => return Err(CoseError::Invalid("unsupported key")),
	};

	let ephemeral = crypto.ecdh_generate(*curve).await?;
	let secret = crypto
		.ecdh(curve.clone(), &ephemeral.private, public)
		.await?;

	let ephemeral_key = ec2_to_cose_key(*curve, &ephemeral.public)?
		.to_cbor_value()
		.map_err(|_| CoseError::Invalid("encode failed"))?;

	let unprotected_header = HeaderBuilder::new()
		.key_id(recipient.kid.to_vec())
		.value(
			iana::HeaderAlgorithmParameter::EphemeralKey as i64,
			ephemeral_key,
		)
		.build();

	let protected_header =
		HeaderBuilder::new().algorithm(key_alg.to_iana()).build();

	let wrapping_key = kek(
		crypto,
		key_alg,
		&secret,
		&ProtectedHeader {
			original_data: None,
			header: protected_header.clone(),
		},
	)
	.await?;

	let wrapped_cek = crypto.wrap_key(&wrapping_key, cek).await?;

	let result = CoseRecipientBuilder::new()
		.protected(protected_header)
		.unprotected(unprotected_header)
		.ciphertext(wrapped_cek)
		.build();

	Ok(result)
}
