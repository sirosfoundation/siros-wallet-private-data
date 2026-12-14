use std::collections::HashSet;

use ciborium::Value;
use coset::{
	CborSerializable, CoseEncrypt, CoseEncrypt0, CoseEncrypt0Builder,
	CoseEncryptBuilder, CoseRecipient, EncryptionContext, HeaderBuilder,
	ProtectedHeader, TaggedCborSerializable, enc_structure_data,
};

use crate::{
	algorithms::{Alg, EncryptAlg, KeyAgreementAlg},
	cose::{
		hpke::{open_cek, seal_cek},
		keys::{Key, RecipientKey},
		resources::{CoseError, ENCAPSULATED_KEY, Result, Typ},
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

/// Each recipient gets the CEK sealed with HPKE (COSE-HPKE Key Encryption mode)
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

	if has_duplicates(recipients.iter().map(|r| r.kid)) {
		return Err(CoseError::Invalid("duplicate recipient"));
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
		let recip = recipient_entry(alg, recipient, &cek)?;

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

	// Before looking for ours, so a junk entry is refused wherever it sits.
	let kids = cose_encrypt
		.recipients
		.iter()
		.map(|r| r.protected.header.key_id.as_slice());
	if has_duplicates(kids) {
		return Err(CoseError::DuplicateRecipient);
	}

	let recipient = cose_encrypt
		.recipients
		.iter()
		.find(|r| r.protected.header.key_id == kid)
		.ok_or(CoseError::NoRecipient)?;

	let key_alg = check_key_agreement_alg(&recipient.protected.header)?;
	if key_alg != KeyAgreementAlg::Hpke1Ke {
		return Err(CoseError::UnsupportedAlgorithm);
	}

	let Some(Value::Bytes(enc)) =
		header_value(&recipient.unprotected, ENCAPSULATED_KEY)
	else {
		return Err(CoseError::Invalid("missing encapsulated key"));
	};

	let protected_bytes = recipient
		.protected
		.original_data
		.as_deref()
		.unwrap_or_default();

	let info = recipient_structure(alg, protected_bytes)?;

	let sealed_cek = recipient
		.ciphertext
		.as_ref()
		.ok_or(CoseError::Invalid("missing sealed cek"))?;

	let cek = open_cek(private_key, enc, &info, sealed_cek)?;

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

fn recipient_entry(
	alg: EncryptAlg,
	recipient: &Recipient<'_>,
	cek: &[u8],
) -> Result<CoseRecipient> {
	let key_alg = recipient.key.alg();
	if key_alg != KeyAgreementAlg::Hpke1Ke {
		return Err(CoseError::UnsupportedAlgorithm);
	}

	let mut protected_header =
		HeaderBuilder::new().key_id(recipient.kid.to_vec()).build();
	protected_header.alg = Some(key_alg.to_cose());

	let protected_header_bytes = protected_header
		.clone()
		.to_vec()
		.map_err(|_| CoseError::Invalid("encode failed"))?;

	let info = recipient_structure(alg, &protected_header_bytes)?;

	let (enc, sealed_cek) = seal_cek(recipient.key, &info, cek)?;

	let unprotected_header = HeaderBuilder::new()
		.value(ENCAPSULATED_KEY, Value::Bytes(enc))
		.build();

	let result = CoseRecipient {
		protected: ProtectedHeader {
			original_data: Some(protected_header_bytes),
			header: protected_header,
		},
		unprotected: unprotected_header,
		ciphertext: Some(sealed_cek),
		..Default::default()
	};

	Ok(result)
}

/// draft-ietf-cose-hpke §3.3.1. Binds the content alg and the recipient's
/// protected header into HPKE's key schedule.
fn recipient_structure(
	next_layer_alg: EncryptAlg,
	protected: &[u8],
) -> Result<Vec<u8>> {
	let structure = Value::Array(vec![
		Value::Text("HPKE Recipient".into()),
		Value::Integer((next_layer_alg.to_iana() as i64).into()),
		Value::Bytes(protected.to_vec()),
		Value::Bytes(vec![]), // recipient_extra_info
	]);

	let mut bytes = Vec::new();
	ciborium::into_writer(&structure, &mut bytes)
		.map_err(|_| CoseError::Invalid("encode failed"))?;

	Ok(bytes)
}

fn has_duplicates<'a>(kids: impl Iterator<Item = &'a [u8]>) -> bool {
	let mut seen = HashSet::new();
	kids.into_iter().any(|kid| !seen.insert(kid))
}
