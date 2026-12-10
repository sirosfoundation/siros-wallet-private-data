use coset::{
	CoseSign, CoseSign1, CoseSign1Builder, CoseSignBuilder, CoseSignature,
	CoseSignatureBuilder, HeaderBuilder, TaggedCborSerializable,
	cbor::value::Value,
};

use crate::{
	algorithms::{Alg, SignAlg},
	cose::{
		keys::{Key, SigningKey},
		resources::{CoseError, PAYLOAD_HASH_ALG, Result, Typ},
		utils::{check_sign_alg, check_typ, header_value, protected},
	},
	deps::crypto::Crypto,
	hash::Hash,
};

/// One signer of a `COSE_Sign`. `kid` is the credential ID.
pub struct Signer<'a> {
	pub alg: SignAlg,
	pub kid: &'a [u8],
	pub private_key: &'a [u8],
}

pub async fn create_sign<C: Crypto>(
	crypto: &C,
	typ: Typ,
	extra_headers: Vec<(i64, Value)>,
	payload: Vec<u8>,
	signers: &[Signer<'_>],
) -> Result<Vec<u8>> {
	let mut sign = CoseSignBuilder::new()
		.protected(protected(typ, None, extra_headers))
		.payload(payload)
		.build();

	for signer in signers {
		let mut protected_header = HeaderBuilder::new()
			.key_id(signer.kid.to_vec())
			.build();
		protected_header.alg = Some(signer.alg.to_cose());

		// kid is in the protected header, so it's signed too
		let mut signature = CoseSignatureBuilder::new()
			.protected(protected_header)
			.build();

		let tbs = sign.tbs_data(&[], &signature);

		signature.signature =
			crypto.sign(signer.alg, signer.private_key, &tbs).await?;
		sign.signatures.push(signature);
	}

	// tagged, so the bytes say what they are on their own
	sign
		.to_tagged_vec()
		.map_err(|_| CoseError::Invalid("encode failed"))
}

/// Checks `typ` and each signature's `alg`, not the signatures themselves:
/// the keys to check them with are usually in the payload. Only the tagged
/// form is accepted, so a step has one encoding.
pub fn parse_sign(bytes: &[u8], typ: Typ) -> Result<CoseSign> {
	let sign = CoseSign::from_tagged_slice(bytes)
		.map_err(|_| CoseError::Invalid("not a COSE_Sign"))?;
	check_typ(&sign.protected.header, typ)?;

	for signature in &sign.signatures {
		check_sign_alg(&signature.protected.header)?;
	}

	Ok(sign)
}

pub async fn verify_sign_signature<C: Crypto>(
	crypto: &C,
	sign: &CoseSign,
	signature: &CoseSignature,
	signing_key: &SigningKey,
) -> Result<()> {
	let header_alg = check_sign_alg(&signature.protected.header)?;
	let tbs = sign.tbs_data(&[], signature);

	if header_alg != signing_key.alg() {
		return Err(CoseError::BadSignature);
	}

	verify(crypto, signing_key, &tbs, &signature.signature).await
}

pub async fn create_sign1<C: Crypto>(
	crypto: &C,
	alg: SignAlg,
	typ: Typ,
	extra_headers: Vec<(i64, Value)>,
	payload: Vec<u8>,
	private_key: &[u8],
) -> Result<Vec<u8>> {
	let mut sign1 = CoseSign1Builder::new()
		.protected(protected(typ, Some(alg.to_iana()), extra_headers))
		.payload(payload)
		.build();
	let tbs = sign1.tbs_data(&[]);

	sign1.signature = crypto.sign(alg, private_key, &tbs).await?;

	sign1
		.to_tagged_vec()
		.map_err(|_| CoseError::Invalid("encode failed"))
}

/// Checks `typ` and `alg`, not the signature: see `parse_sign`.
pub fn parse_sign1(bytes: &[u8], typ: Typ) -> Result<CoseSign1> {
	let sign1 = CoseSign1::from_tagged_slice(bytes)
		.map_err(|_| CoseError::Invalid("not a COSE_Sign1"))?;

	check_typ(&sign1.protected.header, typ)?;
	check_sign_alg(&sign1.protected.header)?;

	Ok(sign1)
}

pub async fn verify_sign1<C: Crypto>(
	crypto: &C,
	sign1: &CoseSign1,
	signing_key: &SigningKey,
) -> Result<()> {
	let header_alg = check_sign_alg(&sign1.protected.header)?;
	let tbs = sign1.tbs_data(&[]);

	if header_alg != signing_key.alg() {
		return Err(CoseError::BadSignature);
	}

	verify(crypto, signing_key, &tbs, &sign1.signature).await
}

/// Signs only the data's hash, so the cost doesn't grow with the data.
pub async fn create_hash_envelope<C: Crypto>(
	crypto: &C,
	alg: SignAlg,
	typ: Typ,
	mut extra_headers: Vec<(i64, Value)>,
	data_hash: &Hash,
	private_key: &[u8],
) -> Result<Vec<u8>> {
	extra_headers.push((PAYLOAD_HASH_ALG, Value::from(data_hash.cose_alg())));

	create_sign1(
		crypto,
		alg,
		typ,
		extra_headers,
		data_hash.digest().to_vec(),
		private_key,
	)
	.await
}

/// Doesn't check the signature: call `verify_sign1` too.
pub fn check_hash_envelope(sign1: &CoseSign1, data_hash: &Hash) -> Result<()> {
	let alg = header_value(&sign1.protected.header, PAYLOAD_HASH_ALG)
		.and_then(|v| v.as_integer())
		.and_then(|i| i64::try_from(i).ok())
		.ok_or(CoseError::Invalid("missing payload_hash_alg"))?;

	if alg != data_hash.cose_alg()
		|| sign1.payload.as_deref() != Some(data_hash.digest())
	{
		return Err(CoseError::DataMismatch);
	}

	Ok(())
}

async fn verify<C: Crypto>(
	crypto: &C,
	signing_key: &SigningKey,
	tbs: &[u8],
	signature: &[u8],
) -> Result<()> {
	if !crypto
		.verify(
			signing_key.alg(),
			signing_key.public().bytes(),
			tbs,
			signature,
		)
		.await?
	{
		return Err(CoseError::BadSignature);
	}
	Ok(())
}
