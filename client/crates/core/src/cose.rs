use coset::{
	Algorithm, CborSerializable, CoseSign, CoseSign1, CoseSign1Builder,
	CoseSignBuilder, CoseSignature, CoseSignatureBuilder, Header, HeaderBuilder,
	Label, cbor::value::Value, iana,
};

use crate::{
	deps::crypto::{Crypto, CryptoError},
	hash::Hash,
};

/// RFC 9596.
const TYP: i64 = 16;
/// COSE Hash Envelope.
pub const PAYLOAD_HASH_ALG: i64 = 258;

type Result<T> = std::result::Result<T, CoseError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
	Es256,
}

impl Alg {
	/// What readers accept. A new algorithm only needs adding here.
	const ALLOWED: [Alg; 1] = [Alg::Es256];

	pub fn to_iana(&self) -> iana::Algorithm {
		match self {
			Alg::Es256 => iana::Algorithm::ES256,
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Typ {
	StepV1,
	PermitV1,
	DataV1,
}

impl Typ {
	pub fn as_str(&self) -> &'static str {
		match self {
			Typ::StepV1 => "application/wallet-step+cose; v=1",
			Typ::PermitV1 => "application/wallet-session-permit+cwt; v=1",
			Typ::DataV1 => "application/wallet-data+cose; v=1",
		}
	}
}

/// One signer of a `COSE_Sign`. `kid` is the credential ID.
pub struct Signer<'a> {
	pub kid: &'a [u8],
	pub private_key: &'a [u8],
}

pub async fn create_sign<C: Crypto>(
	crypto: &C,
	alg: Alg,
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
		// kid is in the protected header, so it's signed too
		let mut signature = CoseSignatureBuilder::new()
			.protected(
				HeaderBuilder::new()
					.algorithm(alg.to_iana())
					.key_id(signer.kid.to_vec())
					.build(),
			)
			.build();
		let tbs = sign.tbs_data(&[], &signature);
		signature.signature = crypto.sign(signer.private_key, &tbs).await?;
		sign.signatures.push(signature);
	}

	sign
		.to_vec()
		.map_err(|_| CoseError::Invalid("encode failed"))
}

/// Checks `typ` and each signature's `alg`, not the signatures themselves:
/// the keys to check them with are usually in the payload.
pub fn parse_sign(bytes: &[u8], typ: Typ) -> Result<CoseSign> {
	let sign = CoseSign::from_slice(bytes)
		.map_err(|_| CoseError::Invalid("not a COSE_Sign"))?;
	check_typ(&sign.protected.header, typ)?;

	for signature in &sign.signatures {
		check_alg(&signature.protected.header)?;
	}

	Ok(sign)
}

pub async fn verify_sign_signature<C: Crypto>(
	crypto: &C,
	sign: &CoseSign,
	signature: &CoseSignature,
	public_key: &[u8],
) -> Result<()> {
	let tbs = sign.tbs_data(&[], signature);

	verify(crypto, public_key, &tbs, &signature.signature).await
}

pub async fn create_sign1<C: Crypto>(
	crypto: &C,
	alg: Alg,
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

	sign1.signature = crypto.sign(private_key, &tbs).await?;

	sign1
		.to_vec()
		.map_err(|_| CoseError::Invalid("encode failed"))
}

/// Checks `typ` and `alg`, not the signature: see `parse_sign`.
pub fn parse_sign1(bytes: &[u8], typ: Typ) -> Result<CoseSign1> {
	let sign1 = CoseSign1::from_slice(bytes)
		.map_err(|_| CoseError::Invalid("not a COSE_Sign1"))?;

	check_typ(&sign1.protected.header, typ)?;
	check_alg(&sign1.protected.header)?;

	Ok(sign1)
}

pub async fn verify_sign1<C: Crypto>(
	crypto: &C,
	sign1: &CoseSign1,
	public_key: &[u8],
) -> Result<()> {
	let tbs = sign1.tbs_data(&[]);

	verify(crypto, public_key, &tbs, &sign1.signature).await
}

/// Signs only the data's hash, so the cost doesn't grow with the data.
pub async fn create_hash_envelope<C: Crypto>(
	crypto: &C,
	alg: Alg,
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

/// Checks that the envelope is for this data. Call `verify_sign1` too.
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

pub fn header_value(header: &Header, label: i64) -> Option<&Value> {
	header
		.rest
		.iter()
		.find(|(l, _)| *l == Label::Int(label))
		.map(|(_, v)| v)
}

fn protected(
	typ: Typ,
	alg: Option<iana::Algorithm>,
	extra_headers: Vec<(i64, Value)>,
) -> Header {
	let mut builder =
		HeaderBuilder::new().value(TYP, Value::Text(typ.as_str().into()));

	if let Some(alg) = alg {
		builder = builder.algorithm(alg);
	}

	for (label, value) in extra_headers {
		builder = builder.value(label, value);
	}

	builder.build()
}

fn check_typ(header: &Header, typ: Typ) -> Result<()> {
	match header_value(header, TYP) {
		Some(Value::Text(text)) if text == typ.as_str() => Ok(()),
		_ => Err(CoseError::UnsupportedTyp),
	}
}

/// Which `alg` the header names, if it's one readers accept.
fn check_alg(header: &Header) -> Result<Alg> {
	Alg::ALLOWED
		.into_iter()
		.find(|alg| header.alg == Some(Algorithm::Assigned(alg.to_iana())))
		.ok_or(CoseError::UnsupportedAlgorithm)
}

async fn verify<C: Crypto>(
	crypto: &C,
	public_key: &[u8],
	tbs: &[u8],
	signature: &[u8],
) -> Result<()> {
	if !crypto.verify(public_key, tbs, signature).await? {
		return Err(CoseError::BadSignature);
	}
	Ok(())
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum CoseError {
	#[error("invalid COSE: {0}")]
	Invalid(&'static str),
	/// Also what an unknown version looks like, since `typ` carries it.
	#[error("unsupported typ")]
	UnsupportedTyp,
	#[error("unsupported algorithm")]
	UnsupportedAlgorithm,
	#[error("bad signature")]
	BadSignature,
	#[error("signed hash doesn't match the data")]
	DataMismatch,
	#[error(transparent)]
	Crypto(#[from] CryptoError),
}

#[cfg(test)]
mod tests {
	use coset::{
		CoseSign1, ProtectedHeader, TaggedCborSerializable, cbor::value::Value,
	};
	use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};

	use super::*;
	use crate::deps::{crypto::KeyPair, test_crypto::TestCrypto};

	const TYPS: [Typ; 3] = [Typ::StepV1, Typ::PermitV1, Typ::DataV1];

	mod sign1 {
		use super::*;

		#[test]
		fn round_trips_the_payload_for_each_typ() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				for typ in TYPS {
					let bytes = create_sign1(&crypto, Alg::Es256, typ, vec![], b"payload".to_vec(), &key.private)
						.await
						.unwrap();

					let sign1 = parse_sign1(&bytes, typ).unwrap();
					verify_sign1(&crypto, &sign1, &key.public).await.unwrap();
					assert_eq!(sign1.payload.as_deref(), Some(&b"payload"[..]), "{typ:?}");
				}
			});
		}

		#[test]
		fn protects_exactly_alg_and_typ() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let bytes = create_sign1(&crypto, Alg::Es256, Typ::PermitV1, vec![], vec![], &key.private)
					.await
					.unwrap();

				let sign1 = CoseSign1::from_slice(&bytes).unwrap();

				assert_eq!(
					protected_map(&sign1.protected),
					Value::Map(vec![
						(int(1), int(-7)),
						(int(16), Value::Text(Typ::PermitV1.as_str().into())),
					])
				);
				assert!(sign1.unprotected.is_empty());
			});
		}

		#[test]
		fn puts_extra_headers_in_the_protected_header() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let extra = vec![(-65537, Value::Bytes(vec![7; 3]))];
				let bytes = create_sign1(&crypto, Alg::Es256, Typ::DataV1, extra, vec![], &key.private)
					.await
					.unwrap();

				let sign1 = parse_sign1(&bytes, Typ::DataV1).unwrap();

				assert_eq!(
					header_value(&sign1.protected.header, -65537),
					Some(&Value::Bytes(vec![7; 3]))
				);
				assert!(sign1.unprotected.is_empty());
			});
		}

		/// Checked with p256 directly against a Sig_structure built by hand, so
		/// it doesn't only prove that coset agrees with itself.
		#[test]
		fn signs_the_rfc_9052_sig_structure() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let bytes = create_sign1(&crypto, Alg::Es256, Typ::DataV1, vec![], b"payload".to_vec(), &key.private)
					.await
					.unwrap();
				let sign1 = CoseSign1::from_slice(&bytes).unwrap();

				let sig_structure = cbor(&Value::Array(vec![
					Value::Text("Signature1".into()),
					Value::Bytes(sign1.protected.original_data.clone().unwrap()),
					Value::Bytes(vec![]),
					Value::Bytes(b"payload".to_vec()),
				]));

				let public = VerifyingKey::from_sec1_bytes(&key.public).unwrap();
				let signature = Signature::from_slice(&sign1.signature).unwrap();
				assert!(public.verify(&sig_structure, &signature).is_ok());
			});
		}

		#[test]
		fn verifies_the_cose_wg_es256_example() {
			pollster::block_on(async {
				let sign1 = CoseSign1::from_tagged_slice(&from_hex(COSE_WG_SIGN1)).unwrap();

				assert_eq!(sign1.tbs_data(&[]), from_hex(COSE_WG_TO_BE_SIGNED));
				verify_sign1(&crypto(), &sign1, &cose_wg_public_key())
					.await
					.unwrap();
			});
		}

		#[test]
		fn refuses_the_cose_wg_example_with_a_changed_payload() {
			pollster::block_on(async {
				let mut sign1 =
					CoseSign1::from_tagged_slice(&from_hex(COSE_WG_SIGN1)).unwrap();
				sign1.payload = Some(b"This is the content!".to_vec());

				let result = verify_sign1(&crypto(), &sign1, &cose_wg_public_key()).await;

				assert!(matches!(result, Err(CoseError::BadSignature)));
			});
		}

		#[test]
		fn refuses_every_other_typ() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				for made in TYPS {
					let bytes = create_sign1(&crypto, Alg::Es256, made, vec![], vec![], &key.private)
						.await
						.unwrap();
					for read in TYPS.into_iter().filter(|t| *t != made) {
						let result = parse_sign1(&bytes, read);
						assert!(
							matches!(result, Err(CoseError::UnsupportedTyp)),
							"{made:?} read as {read:?}"
						);
					}
				}
			});
		}

		#[test]
		fn refuses_a_typ_that_isnt_written_exactly() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let variants = [
					"application/wallet-data+cose;v=1",
					"application/wallet-data+cose; v=2",
					"application/wallet-data+cose",
					"Application/Wallet-Data+COSE; v=1",
					"application/wallet-data+cose; v=1 ",
					"wallet-data-v1",
				];
				for typ in variants {
					let protected = HeaderBuilder::new()
						.algorithm(iana::Algorithm::ES256)
						.value(16, Value::Text(typ.into()))
						.build();
					let bytes = signed_sign1(&crypto, protected, Header::default(), &key).await;

					let result = parse_sign1(&bytes, Typ::DataV1);

					assert!(matches!(result, Err(CoseError::UnsupportedTyp)), "{typ:?}");
				}
			});
		}

		#[test]
		fn refuses_a_typ_that_isnt_text() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let protected = HeaderBuilder::new()
					.algorithm(iana::Algorithm::ES256)
					.value(16, int(1))
					.build();
				let bytes = signed_sign1(&crypto, protected, Header::default(), &key).await;

				let result = parse_sign1(&bytes, Typ::DataV1);

				assert!(matches!(result, Err(CoseError::UnsupportedTyp)));
			});
		}

		#[test]
		fn refuses_a_missing_typ() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let protected = HeaderBuilder::new()
					.algorithm(iana::Algorithm::ES256)
					.build();
				let bytes = signed_sign1(&crypto, protected, Header::default(), &key).await;

				let result = parse_sign1(&bytes, Typ::DataV1);

				assert!(matches!(result, Err(CoseError::UnsupportedTyp)));
			});
		}

		/// Unprotected headers aren't signed, so anyone could change them.
		#[test]
		fn refuses_a_typ_only_in_the_unprotected_header() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let protected = HeaderBuilder::new()
					.algorithm(iana::Algorithm::ES256)
					.build();
				let unprotected = HeaderBuilder::new()
					.value(16, Value::Text(Typ::DataV1.as_str().into()))
					.build();
				let bytes = signed_sign1(&crypto, protected, unprotected, &key).await;

				let result = parse_sign1(&bytes, Typ::DataV1);

				assert!(matches!(result, Err(CoseError::UnsupportedTyp)));
			});
		}

		#[test]
		fn refuses_an_algorithm_that_isnt_allowed() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				for alg in [
					iana::Algorithm::ES384,
					iana::Algorithm::ES512,
					iana::Algorithm::EdDSA,
					iana::Algorithm::PS256,
				] {
					let protected = HeaderBuilder::new()
						.algorithm(alg)
						.value(16, Value::Text(Typ::DataV1.as_str().into()))
						.build();
					let bytes = signed_sign1(&crypto, protected, Header::default(), &key).await;

					let result = parse_sign1(&bytes, Typ::DataV1);

					assert!(matches!(result, Err(CoseError::UnsupportedAlgorithm)), "{alg:?}");
				}
			});
		}

		#[test]
		fn refuses_a_missing_algorithm() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let protected = HeaderBuilder::new()
					.value(16, Value::Text(Typ::DataV1.as_str().into()))
					.build();
				let bytes = signed_sign1(&crypto, protected, Header::default(), &key).await;

				let result = parse_sign1(&bytes, Typ::DataV1);

				assert!(matches!(result, Err(CoseError::UnsupportedAlgorithm)));
			});
		}

		#[test]
		fn refuses_an_algorithm_only_in_the_unprotected_header() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let protected = HeaderBuilder::new()
					.value(16, Value::Text(Typ::DataV1.as_str().into()))
					.build();
				let unprotected = HeaderBuilder::new()
					.algorithm(iana::Algorithm::ES256)
					.build();
				let bytes = signed_sign1(&crypto, protected, unprotected, &key).await;

				let result = parse_sign1(&bytes, Typ::DataV1);

				assert!(matches!(result, Err(CoseError::UnsupportedAlgorithm)));
			});
		}

		#[test]
		fn refuses_a_changed_payload() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let bytes = create_sign1(&crypto, Alg::Es256, Typ::DataV1, vec![], b"payload".to_vec(), &key.private)
					.await
					.unwrap();
				let mut sign1 = CoseSign1::from_slice(&bytes).unwrap();
				sign1.payload = Some(b"payloae".to_vec());

				let result = verify_sign1(&crypto, &sign1, &key.public).await;

				assert!(matches!(result, Err(CoseError::BadSignature)));
			});
		}

		#[test]
		fn refuses_a_changed_protected_header() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let extra = vec![(-65537, Value::Bytes(vec![1]))];
				let bytes = create_sign1(&crypto, Alg::Es256, Typ::DataV1, extra, vec![], &key.private)
					.await
					.unwrap();
				let mut sign1 = CoseSign1::from_slice(&bytes).unwrap();
				let mut header = sign1.protected.header.clone();
				header.rest = vec![
					(Label::Int(16), Value::Text(Typ::DataV1.as_str().into())),
					(Label::Int(-65537), Value::Bytes(vec![2])),
				];
				sign1.protected = ProtectedHeader {
					original_data: None,
					header,
				};
				let reparsed = parse_sign1(&sign1.to_vec().unwrap(), Typ::DataV1).unwrap();

				let result = verify_sign1(&crypto, &reparsed, &key.public).await;

				assert!(matches!(result, Err(CoseError::BadSignature)));
			});
		}

		#[test]
		fn refuses_a_changed_signature() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let bytes = create_sign1(&crypto, Alg::Es256, Typ::DataV1, vec![], vec![], &key.private)
					.await
					.unwrap();
				let mut sign1 = CoseSign1::from_slice(&bytes).unwrap();
				sign1.signature[0] ^= 1;

				let result = verify_sign1(&crypto, &sign1, &key.public).await;

				assert!(matches!(result, Err(CoseError::BadSignature)));
			});
		}

		#[test]
		fn refuses_a_signature_of_the_wrong_length() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let bytes = create_sign1(&crypto, Alg::Es256, Typ::DataV1, vec![], vec![], &key.private)
					.await
					.unwrap();
				let mut sign1 = CoseSign1::from_slice(&bytes).unwrap();
				sign1.signature.truncate(63);

				let result = verify_sign1(&crypto, &sign1, &key.public).await;

				assert!(matches!(result, Err(CoseError::BadSignature)));
			});
		}

		#[test]
		fn refuses_another_key() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let other = super::key(&crypto).await;
				let bytes = create_sign1(&crypto, Alg::Es256, Typ::DataV1, vec![], vec![], &key.private)
					.await
					.unwrap();
				let sign1 = parse_sign1(&bytes, Typ::DataV1).unwrap();

				let result = verify_sign1(&crypto, &sign1, &other.public).await;

				assert!(matches!(result, Err(CoseError::BadSignature)));
			});
		}

		#[test]
		fn refuses_anything_that_isnt_a_cose_sign1() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let sign = create_sign(
					&crypto,
					Alg::Es256,
					Typ::DataV1,
					vec![],
					vec![],
					&[Signer { kid: b"a", private_key: &key.private }],
				)
				.await
				.unwrap();
				let cases: [(&str, Vec<u8>); 4] = [
					("empty", vec![]),
					("garbage", b"not cbor".to_vec()),
					("a map", cbor(&Value::Map(vec![]))),
					("a COSE_Sign", sign),
				];
				for (name, bytes) in cases {
					let result = parse_sign1(&bytes, Typ::DataV1);
					assert!(matches!(result, Err(CoseError::Invalid(_))), "{name}");
				}
			});
		}
	}

	mod sign {
		use super::*;

		#[test]
		fn round_trips_with_a_signature_per_signer() {
			pollster::block_on(async {
				let crypto = crypto();
				let a = key(&crypto).await;
				let b = key(&crypto).await;
				let bytes = create_sign(
					&crypto,
					Alg::Es256,
					Typ::StepV1,
					vec![],
					b"payload".to_vec(),
					&[
						Signer { kid: b"a", private_key: &a.private },
						Signer { kid: b"b", private_key: &b.private },
					],
				)
				.await
				.unwrap();

				let sign = parse_sign(&bytes, Typ::StepV1).unwrap();

				assert_eq!(sign.payload.as_deref(), Some(&b"payload"[..]));
				assert_eq!(sign.signatures.len(), 2);
				for (signature, (kid, k)) in sign.signatures.iter().zip([(b"a", &a), (b"b", &b)]) {
					assert_eq!(signature.protected.header.key_id, kid.to_vec());
					verify_sign_signature(&crypto, &sign, signature, &k.public)
						.await
						.unwrap();
				}
			});
		}

		#[test]
		fn protects_typ_outside_and_alg_and_kid_per_signature() {
			pollster::block_on(async {
				let crypto = crypto();
				let a = key(&crypto).await;
				let bytes = create_sign(
					&crypto,
					Alg::Es256,
					Typ::StepV1,
					vec![],
					vec![],
					&[Signer { kid: b"a", private_key: &a.private }],
				)
				.await
				.unwrap();

				let sign = CoseSign::from_slice(&bytes).unwrap();

				assert_eq!(
					protected_map(&sign.protected),
					Value::Map(vec![(int(16), Value::Text(Typ::StepV1.as_str().into()))])
				);
				assert!(sign.unprotected.is_empty());
				let signature = &sign.signatures[0];
				assert_eq!(
					protected_map(&signature.protected),
					Value::Map(vec![(int(1), int(-7)), (int(4), Value::Bytes(b"a".to_vec()))])
				);
				assert!(signature.unprotected.is_empty());
			});
		}

		/// Checked with p256 directly against a Sig_structure built by hand.
		#[test]
		fn signs_the_rfc_9052_sig_structure() {
			pollster::block_on(async {
				let crypto = crypto();
				let a = key(&crypto).await;
				let bytes = create_sign(
					&crypto,
					Alg::Es256,
					Typ::StepV1,
					vec![],
					b"payload".to_vec(),
					&[Signer { kid: b"a", private_key: &a.private }],
				)
				.await
				.unwrap();
				let sign = CoseSign::from_slice(&bytes).unwrap();
				let signature = &sign.signatures[0];

				let sig_structure = cbor(&Value::Array(vec![
					Value::Text("Signature".into()),
					Value::Bytes(sign.protected.original_data.clone().unwrap()),
					Value::Bytes(signature.protected.original_data.clone().unwrap()),
					Value::Bytes(vec![]),
					Value::Bytes(b"payload".to_vec()),
				]));

				let public = VerifyingKey::from_sec1_bytes(&a.public).unwrap();
				let parsed = Signature::from_slice(&signature.signature).unwrap();
				assert!(public.verify(&sig_structure, &parsed).is_ok());
			});
		}

		#[test]
		fn a_signature_only_verifies_with_its_own_key() {
			pollster::block_on(async {
				let crypto = crypto();
				let a = key(&crypto).await;
				let b = key(&crypto).await;
				let bytes = create_sign(
					&crypto,
					Alg::Es256,
					Typ::StepV1,
					vec![],
					vec![],
					&[
						Signer { kid: b"a", private_key: &a.private },
						Signer { kid: b"b", private_key: &b.private },
					],
				)
				.await
				.unwrap();
				let sign = parse_sign(&bytes, Typ::StepV1).unwrap();

				let result = verify_sign_signature(&crypto, &sign, &sign.signatures[0], &b.public).await;

				assert!(matches!(result, Err(CoseError::BadSignature)));
			});
		}

		#[test]
		fn a_changed_payload_breaks_every_signature() {
			pollster::block_on(async {
				let crypto = crypto();
				let a = key(&crypto).await;
				let b = key(&crypto).await;
				let bytes = create_sign(
					&crypto,
					Alg::Es256,
					Typ::StepV1,
					vec![],
					b"payload".to_vec(),
					&[
						Signer { kid: b"a", private_key: &a.private },
						Signer { kid: b"b", private_key: &b.private },
					],
				)
				.await
				.unwrap();
				let mut sign = CoseSign::from_slice(&bytes).unwrap();
				sign.payload = Some(b"payloae".to_vec());

				for (signature, k) in sign.signatures.iter().zip([&a, &b]) {
					let result = verify_sign_signature(&crypto, &sign, signature, &k.public).await;
					assert!(matches!(result, Err(CoseError::BadSignature)));
				}
			});
		}

		/// The kid is signed, so a signature can't be passed off as another
		/// signer's.
		#[test]
		fn a_changed_kid_breaks_the_signature() {
			pollster::block_on(async {
				let crypto = crypto();
				let a = key(&crypto).await;
				let bytes = create_sign(
					&crypto,
					Alg::Es256,
					Typ::StepV1,
					vec![],
					vec![],
					&[Signer { kid: b"a", private_key: &a.private }],
				)
				.await
				.unwrap();
				let mut sign = CoseSign::from_slice(&bytes).unwrap();
				let mut header = sign.signatures[0].protected.header.clone();
				header.key_id = b"b".to_vec();
				sign.signatures[0].protected = ProtectedHeader {
					original_data: None,
					header,
				};
				let reparsed = parse_sign(&sign.to_vec().unwrap(), Typ::StepV1).unwrap();

				let result =
					verify_sign_signature(&crypto, &reparsed, &reparsed.signatures[0], &a.public).await;

				assert!(matches!(result, Err(CoseError::BadSignature)));
			});
		}

		#[test]
		fn refuses_every_other_typ() {
			pollster::block_on(async {
				let crypto = crypto();
				let a = key(&crypto).await;
				for made in TYPS {
					let bytes = create_sign(
						&crypto,
						Alg::Es256,
						made,
						vec![],
						vec![],
						&[Signer { kid: b"a", private_key: &a.private }],
					)
					.await
					.unwrap();
					for read in TYPS.into_iter().filter(|t| *t != made) {
						let result = parse_sign(&bytes, read);
						assert!(
							matches!(result, Err(CoseError::UnsupportedTyp)),
							"{made:?} read as {read:?}"
						);
					}
				}
			});
		}

		#[test]
		fn refuses_a_signature_with_an_algorithm_that_isnt_allowed() {
			pollster::block_on(async {
				let crypto = crypto();
				let a = key(&crypto).await;
				let bytes = create_sign(
					&crypto,
					Alg::Es256,
					Typ::StepV1,
					vec![],
					vec![],
					&[
						Signer { kid: b"a", private_key: &a.private },
						Signer { kid: b"b", private_key: &a.private },
					],
				)
				.await
				.unwrap();
				let mut sign = CoseSign::from_slice(&bytes).unwrap();
				let mut header = sign.signatures[1].protected.header.clone();
				header.alg = Some(Algorithm::Assigned(iana::Algorithm::ES384));
				sign.signatures[1].protected = ProtectedHeader {
					original_data: None,
					header,
				};

				let result = parse_sign(&sign.to_vec().unwrap(), Typ::StepV1);

				assert!(matches!(result, Err(CoseError::UnsupportedAlgorithm)));
			});
		}

		#[test]
		fn refuses_anything_that_isnt_a_cose_sign() {
			pollster::block_on(async {
				let crypto = crypto();
				let a = key(&crypto).await;
				let sign1 = create_sign1(&crypto, Alg::Es256, Typ::StepV1, vec![], vec![], &a.private)
					.await
					.unwrap();
				let cases: [(&str, Vec<u8>); 3] = [
					("empty", vec![]),
					("garbage", b"not cbor".to_vec()),
					("a COSE_Sign1", sign1),
				];
				for (name, bytes) in cases {
					let result = parse_sign(&bytes, Typ::StepV1);
					assert!(matches!(result, Err(CoseError::Invalid(_))), "{name}");
				}
			});
		}
	}

	mod hash_envelope {
		use super::*;

		#[test]
		fn signs_the_digest_and_names_its_algorithm() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				for hash in [Hash::sha384(b"data"), Hash::sha512(b"data")] {
					let bytes = create_hash_envelope(&crypto, Alg::Es256, Typ::DataV1, vec![], &hash, &key.private)
						.await
						.unwrap();

					let sign1 = parse_sign1(&bytes, Typ::DataV1).unwrap();

					verify_sign1(&crypto, &sign1, &key.public).await.unwrap();
					assert_eq!(sign1.payload.as_deref(), Some(hash.digest()));
					assert_eq!(
						header_value(&sign1.protected.header, PAYLOAD_HASH_ALG),
						Some(&int(hash.cose_alg()))
					);
				}
			});
		}

		#[test]
		fn keeps_extra_headers_next_to_payload_hash_alg() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let extra = vec![(-65537, Value::Bytes(vec![7]))];
				let bytes =
					create_hash_envelope(&crypto, Alg::Es256, Typ::DataV1, extra, &Hash::new(b"data"), &key.private)
						.await
						.unwrap();

				let sign1 = parse_sign1(&bytes, Typ::DataV1).unwrap();

				assert_eq!(
					header_value(&sign1.protected.header, -65537),
					Some(&Value::Bytes(vec![7]))
				);
			});
		}

		#[test]
		fn accepts_the_data_it_was_made_for() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				for hash in [Hash::sha384(b"data"), Hash::sha512(b"data")] {
					let bytes = create_hash_envelope(&crypto, Alg::Es256, Typ::DataV1, vec![], &hash, &key.private)
						.await
						.unwrap();
					let sign1 = parse_sign1(&bytes, Typ::DataV1).unwrap();

					check_hash_envelope(&sign1, &hash).unwrap();
				}
			});
		}

		#[test]
		fn refuses_other_data() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let bytes =
					create_hash_envelope(&crypto, Alg::Es256, Typ::DataV1, vec![], &Hash::new(b"data"), &key.private)
						.await
						.unwrap();
				let sign1 = parse_sign1(&bytes, Typ::DataV1).unwrap();

				let result = check_hash_envelope(&sign1, &Hash::new(b"other"));

				assert!(matches!(result, Err(CoseError::DataMismatch)));
			});
		}

		#[test]
		fn refuses_the_same_data_hashed_with_another_algorithm() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let bytes =
					create_hash_envelope(&crypto, Alg::Es256, Typ::DataV1, vec![], &Hash::sha512(b"data"), &key.private)
						.await
						.unwrap();
				let sign1 = parse_sign1(&bytes, Typ::DataV1).unwrap();

				let result = check_hash_envelope(&sign1, &Hash::sha384(b"data"));

				assert!(matches!(result, Err(CoseError::DataMismatch)));
			});
		}

		/// The digest alone isn't enough: the header has to name the same
		/// algorithm.
		#[test]
		fn refuses_a_payload_hash_alg_that_doesnt_match() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let hash = Hash::sha512(b"data");
				let extra = vec![(PAYLOAD_HASH_ALG, int(Hash::SHA384))];
				let bytes = create_sign1(&crypto, Alg::Es256, Typ::DataV1, extra, hash.digest().to_vec(), &key.private)
					.await
					.unwrap();
				let sign1 = parse_sign1(&bytes, Typ::DataV1).unwrap();

				let result = check_hash_envelope(&sign1, &hash);

				assert!(matches!(result, Err(CoseError::DataMismatch)));
			});
		}

		#[test]
		fn refuses_a_missing_payload_hash_alg() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let hash = Hash::new(b"data");
				let bytes = create_sign1(&crypto, Alg::Es256, Typ::DataV1, vec![], hash.digest().to_vec(), &key.private)
					.await
					.unwrap();
				let sign1 = parse_sign1(&bytes, Typ::DataV1).unwrap();

				let result = check_hash_envelope(&sign1, &hash);

				assert!(matches!(result, Err(CoseError::Invalid(_))));
			});
		}

		#[test]
		fn refuses_a_payload_hash_alg_only_in_the_unprotected_header() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let hash = Hash::new(b"data");
				let protected = HeaderBuilder::new()
					.algorithm(iana::Algorithm::ES256)
					.value(16, Value::Text(Typ::DataV1.as_str().into()))
					.build();
				let unprotected = HeaderBuilder::new()
					.value(PAYLOAD_HASH_ALG, int(hash.cose_alg()))
					.build();
				let mut sign1 = CoseSign1Builder::new()
					.protected(protected)
					.unprotected(unprotected)
					.payload(hash.digest().to_vec())
					.build();
				sign1.signature = crypto.sign(&key.private, &sign1.tbs_data(&[])).await.unwrap();
				let sign1 = parse_sign1(&sign1.to_vec().unwrap(), Typ::DataV1).unwrap();

				let result = check_hash_envelope(&sign1, &hash);

				assert!(matches!(result, Err(CoseError::Invalid(_))));
			});
		}

		#[test]
		fn refuses_an_envelope_without_a_payload() {
			pollster::block_on(async {
				let crypto = crypto();
				let key = key(&crypto).await;
				let hash = Hash::new(b"data");
				let protected = HeaderBuilder::new()
					.algorithm(iana::Algorithm::ES256)
					.value(16, Value::Text(Typ::DataV1.as_str().into()))
					.value(PAYLOAD_HASH_ALG, int(hash.cose_alg()))
					.build();
				let mut sign1 = CoseSign1Builder::new().protected(protected).build();
				sign1.signature = crypto.sign(&key.private, &sign1.tbs_data(&[])).await.unwrap();
				let sign1 = parse_sign1(&sign1.to_vec().unwrap(), Typ::DataV1).unwrap();

				let result = check_hash_envelope(&sign1, &hash);

				assert!(matches!(result, Err(CoseError::DataMismatch)));
			});
		}
	}

	/// COSE_Sign1 from cose-wg/Examples, ecdsa-examples/ecdsa-sig-01.json.
	const COSE_WG_SIGN1: &str = "D28445A201260300A10442313154546869732069732074686520636F6E74656E742E58406520BBAF2081D7E0ED0F95F76EB0733D667005F7467CEC4B87B9381A6BA1EDE8E00DF29F32A37230F39A842A54821FDD223092819D7728EFB9D3A0080B75380B";
	const COSE_WG_TO_BE_SIGNED: &str =
		"846A5369676E61747572653145A2012603004054546869732069732074686520636F6E74656E742E";
	const COSE_WG_X: &str = "usWxHK2PmfnHKwXPS54m0kTcGJ90UiglWiGahtagnv8";
	const COSE_WG_Y: &str = "IBOL-C3BttVivg-lSreASjpkttcsz-1rb7btKLv8EX4";

	fn crypto() -> TestCrypto {
		TestCrypto::new(&[0; 32])
	}

	async fn key(crypto: &TestCrypto) -> KeyPair {
		crypto.sign_generate().await.unwrap()
	}

	/// Signs whatever headers it's given, so tests can make objects the
	/// create functions would never write.
	async fn signed_sign1(
		crypto: &TestCrypto,
		protected: Header,
		unprotected: Header,
		key: &KeyPair,
	) -> Vec<u8> {
		let mut sign1 = CoseSign1Builder::new()
			.protected(protected)
			.unprotected(unprotected)
			.payload(vec![])
			.build();
		sign1.signature = crypto.sign(&key.private, &sign1.tbs_data(&[])).await.unwrap();
		sign1.to_vec().unwrap()
	}

	fn cose_wg_public_key() -> Vec<u8> {
		[vec![0x04], from_base64url(COSE_WG_X), from_base64url(COSE_WG_Y)].concat()
	}

	fn protected_map(protected: &ProtectedHeader) -> Value {
		ciborium::from_reader(protected.original_data.as_deref().unwrap()).unwrap()
	}

	fn int(n: i64) -> Value {
		Value::Integer(n.into())
	}

	fn cbor(value: &Value) -> Vec<u8> {
		let mut bytes = Vec::new();
		ciborium::into_writer(value, &mut bytes).unwrap();
		bytes
	}

	fn from_hex(text: &str) -> Vec<u8> {
		(0..text.len())
			.step_by(2)
			.map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
			.collect()
	}

	fn from_base64url(text: &str) -> Vec<u8> {
		const ALPHABET: &[u8] =
			b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
		let mut bits = 0u32;
		let mut count = 0;
		let mut out = Vec::new();
		for c in text.bytes() {
			let value = ALPHABET.iter().position(|&a| a == c).unwrap() as u32;
			bits = (bits << 6) | value;
			count += 6;
			if count >= 8 {
				count -= 8;
				out.push((bits >> count) as u8);
				bits &= (1 << count) - 1;
			}
		}
		out
	}
}
