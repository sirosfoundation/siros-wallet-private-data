use coset::{
	Algorithm, AsCborValue, CborSerializable, CoseEncrypt, CoseEncrypt0,
	CoseEncrypt0Builder, CoseKey, CoseKeyBuilder, CoseRecipient, CoseSign,
	CoseSign1, CoseSign1Builder, EncryptionContext, Header, HeaderBuilder,
	KeyType, Label, ProtectedHeader, TaggedCborSerializable, cbor::value::Value,
	enc_structure_data, iana,
};
use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier};

use super::{
	encryption::{Recipient, decrypt, decrypt0, encrypt, encrypt0, kek},
	hpke::{open_cek, seal_cek},
	keys::{
		Key, PublicKey, RecipientKey, SigningKey, ec2_from_cose_key,
		ec2_to_cose_key, from_cose_key, generate_recipient_key,
		generate_signing_key, to_cose_key,
	},
	resources::{CoseError, PAYLOAD_HASH_ALG, Typ},
	signing::{
		Signer, check_hash_envelope, create_hash_envelope, create_sign,
		create_sign1, parse_sign, parse_sign1, verify_sign_signature, verify_sign1,
	},
	utils::header_value,
};
use crate::{
	algorithms::{Alg, Curve, EncryptAlg, HkdfHash, KeyAgreementAlg, SignAlg},
	deps::{
		crypto::{Crypto, RawKeyPair},
		test_crypto::TestCrypto,
	},
	hash::Hash,
};

const TYPS: [Typ; 3] = [Typ::StepV1, Typ::PermitV1, Typ::DataV1];

mod sign1 {
	use super::*;

	#[test]
	fn round_trips_the_payload_for_each_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = key(&crypto).await;
			for typ in TYPS {
				let bytes = create_sign1(
					&crypto,
					SignAlg::Es384,
					typ,
					vec![],
					b"payload".to_vec(),
					&key.private,
				)
				.await
				.unwrap();

				let sign1 = parse_sign1(&bytes, typ).unwrap();
				verify_sign1(&crypto, &sign1, &es384_public(&key))
					.await
					.unwrap();
				assert_eq!(sign1.payload.as_deref(), Some(&b"payload"[..]), "{typ:?}");
			}
		});
	}

	#[test]
	fn protects_exactly_alg_and_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = key(&crypto).await;
			let bytes = create_sign1(
				&crypto,
				SignAlg::Es384,
				Typ::PermitV1,
				vec![],
				vec![],
				&key.private,
			)
			.await
			.unwrap();

			let sign1 = CoseSign1::from_tagged_slice(&bytes).unwrap();

			assert_eq!(
				protected_map(&sign1.protected),
				Value::Map(vec![
					(int(1), int(-35)),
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
			let bytes = create_sign1(
				&crypto,
				SignAlg::Es384,
				Typ::DataV1,
				extra,
				vec![],
				&key.private,
			)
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

	/// Checked with p384 directly against a Sig_structure built by hand, so
	/// it doesn't only prove that coset agrees with itself.
	#[test]
	fn signs_the_rfc_9052_sig_structure() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = key(&crypto).await;
			let bytes = create_sign1(
				&crypto,
				SignAlg::Es384,
				Typ::DataV1,
				vec![],
				b"payload".to_vec(),
				&key.private,
			)
			.await
			.unwrap();
			let sign1 = CoseSign1::from_tagged_slice(&bytes).unwrap();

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
	fn verifies_the_cose_wg_es384_example() {
		pollster::block_on(async {
			let sign1 =
				CoseSign1::from_tagged_slice(&from_hex(COSE_WG_SIGN1)).unwrap();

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
				let bytes = create_sign1(
					&crypto,
					SignAlg::Es384,
					made,
					vec![],
					vec![],
					&key.private,
				)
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

	/// Only an exact match is accepted, and a near miss isn't a version
	/// either: it's just not an object of this kind.
	#[test]
	fn refuses_a_typ_that_isnt_written_exactly() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = key(&crypto).await;
			let variants = [
				"application/wallet-data+cose;v=1",
				"application/wallet-data+cose",
				"Application/Wallet-Data+COSE; v=1",
				"application/wallet-data+cose; v=1 ",
				" application/wallet-data+cose; v=1",
				"application/wallet-data+cose; v=01",
				"application/wallet-data+cose; v=1; v=2",
				"wallet-data-v1",
			];
			for typ in variants {
				let bytes = sign1_with_typ(&crypto, typ, &key).await;

				let result = parse_sign1(&bytes, Typ::DataV1);

				assert!(matches!(result, Err(CoseError::UnsupportedTyp)), "{typ:?}");
			}
		});
	}

	/// The same media type with another version number, so the caller can
	/// tell an update is needed.
	#[test]
	fn refuses_another_version_as_an_unsupported_version() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = key(&crypto).await;
			let cases = [
				("application/wallet-data+cose; v=2", 2),
				("application/wallet-data+cose; v=0", 0),
				("application/wallet-data+cose; v=255", 255),
				("application/wallet-data+cose;v=2", 2),
				("application/wallet-data+cose ;  v=3 ", 3),
			];
			for (typ, version) in cases {
				let bytes = sign1_with_typ(&crypto, typ, &key).await;

				let result = parse_sign1(&bytes, Typ::DataV1);

				assert!(
					matches!(result, Err(CoseError::UnsupportedVersion(v)) if v == version),
					"{typ:?}"
				);
			}
		});
	}

	/// Only a number that fits is a version; another media type at any
	/// version is still the wrong kind of object.
	#[test]
	fn a_version_needs_the_same_media_type_and_a_number() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = key(&crypto).await;
			let variants = [
				"application/wallet-data+cose; v=256",
				"application/wallet-data+cose; v=-1",
				"application/wallet-data+cose; v=two",
				"application/wallet-data+cose; v=",
				"application/wallet-data+cose; version=2",
				"application/wallet-step+cose; v=2",
				"application/wallet-data+cose; v=2; x=1",
			];
			for typ in variants {
				let bytes = sign1_with_typ(&crypto, typ, &key).await;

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
				.algorithm(iana::Algorithm::ES384)
				.value(16, int(1))
				.build();
			let bytes =
				signed_sign1(&crypto, protected, Header::default(), &key).await;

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
				.algorithm(iana::Algorithm::ES384)
				.build();
			let bytes =
				signed_sign1(&crypto, protected, Header::default(), &key).await;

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
				.algorithm(iana::Algorithm::ES384)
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
				iana::Algorithm::ES256,
				iana::Algorithm::ES512,
				iana::Algorithm::EdDSA,
				iana::Algorithm::PS256,
			] {
				let protected = HeaderBuilder::new()
					.algorithm(alg)
					.value(16, Value::Text(Typ::DataV1.as_str().into()))
					.build();
				let bytes =
					signed_sign1(&crypto, protected, Header::default(), &key).await;

				let result = parse_sign1(&bytes, Typ::DataV1);

				assert!(
					matches!(result, Err(CoseError::UnsupportedAlgorithm)),
					"{alg:?}"
				);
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
			let bytes =
				signed_sign1(&crypto, protected, Header::default(), &key).await;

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
				.algorithm(iana::Algorithm::ES384)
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
			let bytes = create_sign1(
				&crypto,
				SignAlg::Es384,
				Typ::DataV1,
				vec![],
				b"payload".to_vec(),
				&key.private,
			)
			.await
			.unwrap();
			let mut sign1 = CoseSign1::from_tagged_slice(&bytes).unwrap();
			sign1.payload = Some(b"payloae".to_vec());

			let result = verify_sign1(&crypto, &sign1, &es384_public(&key)).await;

			assert!(matches!(result, Err(CoseError::BadSignature)));
		});
	}

	#[test]
	fn refuses_a_changed_protected_header() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = key(&crypto).await;
			let extra = vec![(-65537, Value::Bytes(vec![1]))];
			let bytes = create_sign1(
				&crypto,
				SignAlg::Es384,
				Typ::DataV1,
				extra,
				vec![],
				&key.private,
			)
			.await
			.unwrap();
			let mut sign1 = CoseSign1::from_tagged_slice(&bytes).unwrap();
			let mut header = sign1.protected.header.clone();
			header.rest = vec![
				(Label::Int(16), Value::Text(Typ::DataV1.as_str().into())),
				(Label::Int(-65537), Value::Bytes(vec![2])),
			];
			sign1.protected = ProtectedHeader {
				original_data: None,
				header,
			};
			let reparsed =
				parse_sign1(&sign1.to_tagged_vec().unwrap(), Typ::DataV1).unwrap();

			let result = verify_sign1(&crypto, &reparsed, &es384_public(&key)).await;

			assert!(matches!(result, Err(CoseError::BadSignature)));
		});
	}

	#[test]
	fn refuses_a_changed_signature() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = key(&crypto).await;
			let bytes = create_sign1(
				&crypto,
				SignAlg::Es384,
				Typ::DataV1,
				vec![],
				vec![],
				&key.private,
			)
			.await
			.unwrap();
			let mut sign1 = CoseSign1::from_tagged_slice(&bytes).unwrap();
			sign1.signature[0] ^= 1;

			let result = verify_sign1(&crypto, &sign1, &es384_public(&key)).await;

			assert!(matches!(result, Err(CoseError::BadSignature)));
		});
	}

	#[test]
	fn refuses_a_signature_of_the_wrong_length() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = key(&crypto).await;
			let bytes = create_sign1(
				&crypto,
				SignAlg::Es384,
				Typ::DataV1,
				vec![],
				vec![],
				&key.private,
			)
			.await
			.unwrap();
			let mut sign1 = CoseSign1::from_tagged_slice(&bytes).unwrap();
			sign1.signature.truncate(63);

			let result = verify_sign1(&crypto, &sign1, &es384_public(&key)).await;

			assert!(matches!(result, Err(CoseError::BadSignature)));
		});
	}

	#[test]
	fn refuses_another_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = key(&crypto).await;
			let other = super::key(&crypto).await;
			let bytes = create_sign1(
				&crypto,
				SignAlg::Es384,
				Typ::DataV1,
				vec![],
				vec![],
				&key.private,
			)
			.await
			.unwrap();
			let sign1 = parse_sign1(&bytes, Typ::DataV1).unwrap();

			let result = verify_sign1(&crypto, &sign1, &es384_public(&other)).await;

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
				Typ::DataV1,
				vec![],
				vec![],
				&[signer(b"a", &key)],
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

/// Every message is written tagged and only read tagged, so each object has
/// one encoding, and the bytes say what they are on their own.
mod tagging {
	use super::*;

	#[test]
	fn writes_each_message_with_its_cose_tag() {
		pollster::block_on(async {
			let crypto = crypto();
			let (sign, sign1, encrypt, encrypt0) = one_of_each(&crypto).await;
			let cases: [(&str, &[u8], Vec<u8>); 4] = [
				("COSE_Sign", &[0xd8, 98], untagged_sign(&sign)),
				("COSE_Sign1", &[0xd2], untagged_sign1(&sign1)),
				("COSE_Encrypt", &[0xd8, 96], untagged_encrypt(&encrypt)),
				("COSE_Encrypt0", &[0xd0], untagged_encrypt0(&encrypt0)),
			];
			let written = [&sign, &sign1, &encrypt, &encrypt0];

			for ((name, tag, untagged), bytes) in cases.into_iter().zip(written) {
				assert_eq!(*bytes, [tag, untagged.as_slice()].concat(), "{name}");
			}
		});
	}

	#[test]
	fn refuses_the_untagged_form() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let (sign, sign1, _, encrypt0) = one_of_each(&crypto).await;
			let encrypt = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;

			let sign = parse_sign(&untagged_sign(&sign), Typ::StepV1);
			let sign1 = parse_sign1(&untagged_sign1(&sign1), Typ::DataV1);
			let encrypt =
				open(&crypto, &untagged_encrypt(&encrypt), b"a", &a, b"").await;
			let encrypt0 = decrypt0(
				&crypto,
				&untagged_encrypt0(&encrypt0),
				Typ::PrivateKeyV1,
				&KEY,
				b"",
			)
			.await;

			assert!(matches!(sign, Err(CoseError::Invalid(_))));
			assert!(matches!(sign1, Err(CoseError::Invalid(_))));
			assert!(matches!(encrypt, Err(CoseError::Invalid(_))));
			assert!(matches!(encrypt0, Err(CoseError::Invalid(_))));
		});
	}

	#[test]
	fn refuses_another_messages_tag() {
		pollster::block_on(async {
			let crypto = crypto();
			let (_, sign1, _, _) = one_of_each(&crypto).await;
			// the COSE_Encrypt0 tag in front of a COSE_Sign1
			let retagged = [&[0xd0][..], &untagged_sign1(&sign1)].concat();

			let result = parse_sign1(&retagged, Typ::DataV1);

			assert!(matches!(result, Err(CoseError::Invalid(_))));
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
				Typ::StepV1,
				vec![],
				b"payload".to_vec(),
				&[signer(b"a", &a), signer(b"b", &b)],
			)
			.await
			.unwrap();

			let sign = parse_sign(&bytes, Typ::StepV1).unwrap();

			assert_eq!(sign.payload.as_deref(), Some(&b"payload"[..]));
			assert_eq!(sign.signatures.len(), 2);
			for (signature, (kid, k)) in
				sign.signatures.iter().zip([(b"a", &a), (b"b", &b)])
			{
				assert_eq!(signature.protected.header.key_id, kid.to_vec());
				verify_sign_signature(&crypto, &sign, signature, &es384_public(k))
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
			let bytes =
				create_sign(&crypto, Typ::StepV1, vec![], vec![], &[signer(b"a", &a)])
					.await
					.unwrap();

			let sign = CoseSign::from_tagged_slice(&bytes).unwrap();

			assert_eq!(
				protected_map(&sign.protected),
				Value::Map(vec![(int(16), Value::Text(Typ::StepV1.as_str().into()))])
			);
			assert!(sign.unprotected.is_empty());
			let signature = &sign.signatures[0];
			assert_eq!(
				protected_map(&signature.protected),
				Value::Map(vec![
					(int(1), int(-35)),
					(int(4), Value::Bytes(b"a".to_vec()))
				])
			);
			assert!(signature.unprotected.is_empty());
		});
	}

	#[test]
	fn signs_the_rfc_9052_sig_structure() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = key(&crypto).await;
			let bytes = create_sign(
				&crypto,
				Typ::StepV1,
				vec![],
				b"payload".to_vec(),
				&[signer(b"a", &a)],
			)
			.await
			.unwrap();
			let sign = CoseSign::from_tagged_slice(&bytes).unwrap();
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
				Typ::StepV1,
				vec![],
				vec![],
				&[signer(b"a", &a), signer(b"b", &b)],
			)
			.await
			.unwrap();
			let sign = parse_sign(&bytes, Typ::StepV1).unwrap();

			let result = verify_sign_signature(
				&crypto,
				&sign,
				&sign.signatures[0],
				&es384_public(&b),
			)
			.await;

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
				Typ::StepV1,
				vec![],
				b"payload".to_vec(),
				&[signer(b"a", &a), signer(b"b", &b)],
			)
			.await
			.unwrap();
			let mut sign = CoseSign::from_tagged_slice(&bytes).unwrap();
			sign.payload = Some(b"payloae".to_vec());

			for (signature, k) in sign.signatures.iter().zip([&a, &b]) {
				let result =
					verify_sign_signature(&crypto, &sign, signature, &es384_public(k))
						.await;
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
			let bytes =
				create_sign(&crypto, Typ::StepV1, vec![], vec![], &[signer(b"a", &a)])
					.await
					.unwrap();
			let mut sign = CoseSign::from_tagged_slice(&bytes).unwrap();
			let mut header = sign.signatures[0].protected.header.clone();
			header.key_id = b"b".to_vec();
			sign.signatures[0].protected = ProtectedHeader {
				original_data: None,
				header,
			};
			let reparsed =
				parse_sign(&sign.to_tagged_vec().unwrap(), Typ::StepV1).unwrap();

			let result = verify_sign_signature(
				&crypto,
				&reparsed,
				&reparsed.signatures[0],
				&es384_public(&a),
			)
			.await;

			assert!(matches!(result, Err(CoseError::BadSignature)));
		});
	}

	#[test]
	fn refuses_every_other_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = key(&crypto).await;
			for made in TYPS {
				let bytes =
					create_sign(&crypto, made, vec![], vec![], &[signer(b"a", &a)])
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
				Typ::StepV1,
				vec![],
				vec![],
				&[signer(b"a", &a), signer(b"b", &a)],
			)
			.await
			.unwrap();
			let mut sign = CoseSign::from_tagged_slice(&bytes).unwrap();
			let mut header = sign.signatures[1].protected.header.clone();
			header.alg = Some(Algorithm::Assigned(iana::Algorithm::ES512));
			sign.signatures[1].protected = ProtectedHeader {
				original_data: None,
				header,
			};

			let result = parse_sign(&sign.to_tagged_vec().unwrap(), Typ::StepV1);

			assert!(matches!(result, Err(CoseError::UnsupportedAlgorithm)));
		});
	}

	#[test]
	fn refuses_anything_that_isnt_a_cose_sign() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = key(&crypto).await;
			let sign1 = create_sign1(
				&crypto,
				SignAlg::Es384,
				Typ::StepV1,
				vec![],
				vec![],
				&a.private,
			)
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
				let bytes = create_hash_envelope(
					&crypto,
					SignAlg::Es384,
					Typ::DataV1,
					vec![],
					&hash,
					&key.private,
				)
				.await
				.unwrap();

				let sign1 = parse_sign1(&bytes, Typ::DataV1).unwrap();

				verify_sign1(&crypto, &sign1, &es384_public(&key))
					.await
					.unwrap();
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
			let bytes = create_hash_envelope(
				&crypto,
				SignAlg::Es384,
				Typ::DataV1,
				extra,
				&Hash::new(b"data"),
				&key.private,
			)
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
				let bytes = create_hash_envelope(
					&crypto,
					SignAlg::Es384,
					Typ::DataV1,
					vec![],
					&hash,
					&key.private,
				)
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
			let bytes = create_hash_envelope(
				&crypto,
				SignAlg::Es384,
				Typ::DataV1,
				vec![],
				&Hash::new(b"data"),
				&key.private,
			)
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
			let bytes = create_hash_envelope(
				&crypto,
				SignAlg::Es384,
				Typ::DataV1,
				vec![],
				&Hash::sha512(b"data"),
				&key.private,
			)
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
			let bytes = create_sign1(
				&crypto,
				SignAlg::Es384,
				Typ::DataV1,
				extra,
				hash.digest().to_vec(),
				&key.private,
			)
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
			let bytes = create_sign1(
				&crypto,
				SignAlg::Es384,
				Typ::DataV1,
				vec![],
				hash.digest().to_vec(),
				&key.private,
			)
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
				.algorithm(iana::Algorithm::ES384)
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
			sign1.signature = crypto
				.sign(SignAlg::Es384, &key.private, &sign1.tbs_data(&[]))
				.await
				.unwrap();
			let sign1 =
				parse_sign1(&sign1.to_tagged_vec().unwrap(), Typ::DataV1).unwrap();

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
				.algorithm(iana::Algorithm::ES384)
				.value(16, Value::Text(Typ::DataV1.as_str().into()))
				.value(PAYLOAD_HASH_ALG, int(hash.cose_alg()))
				.build();
			let mut sign1 = CoseSign1Builder::new().protected(protected).build();
			sign1.signature = crypto
				.sign(SignAlg::Es384, &key.private, &sign1.tbs_data(&[]))
				.await
				.unwrap();
			let sign1 =
				parse_sign1(&sign1.to_tagged_vec().unwrap(), Typ::DataV1).unwrap();

			let result = check_hash_envelope(&sign1, &hash);

			assert!(matches!(result, Err(CoseError::DataMismatch)));
		});
	}
}

mod cose_key {
	use super::*;

	#[test]
	fn round_trips_a_signing_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = es384_public(&key(&crypto).await);

			let decoded: SigningKey =
				from_cose_key(&to_cose_key(&key).unwrap()).unwrap();

			assert_eq!(decoded, key);
		});
	}

	#[test]
	fn round_trips_a_recipient_key_on_every_allowed_curve() {
		for curve in Curve::ALLOWED {
			let size = curve.coordinate_size();
			let key = RecipientKey::new(
				PublicKey::Ec2(
					curve,
					[vec![0x04], vec![1; size], vec![2; size]].concat(),
				),
				KeyAgreementAlg::EcdhEsA256Kw,
			)
			.unwrap();

			let decoded: RecipientKey =
				from_cose_key(&to_cose_key(&key).unwrap()).unwrap();

			assert_eq!(decoded, key, "{curve:?}");
		}
	}

	#[test]
	fn round_trips_through_bytes() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = es384_public(&key(&crypto).await);
			let bytes = to_cose_key(&key).unwrap().to_vec().unwrap();

			let decoded: SigningKey =
				from_cose_key(&CoseKey::from_slice(&bytes).unwrap()).unwrap();

			assert_eq!(decoded, key);
		});
	}

	#[test]
	fn writes_exactly_kty_alg_crv_x_and_y() {
		let x = vec![1; 48];
		let y = vec![2; 48];
		let public =
			PublicKey::Ec2(Curve::P384, [vec![0x04], x.clone(), y.clone()].concat());
		let signing = SigningKey::new(public.clone(), SignAlg::Es384).unwrap();
		let recipient =
			RecipientKey::new(public, KeyAgreementAlg::EcdhEsA256Kw).unwrap();

		for (name, bytes, alg) in [
			(
				"signing",
				to_cose_key(&signing).unwrap().to_vec().unwrap(),
				-35,
			),
			(
				"recipient",
				to_cose_key(&recipient).unwrap().to_vec().unwrap(),
				-31,
			),
		] {
			let map: Value = ciborium::from_reader(bytes.as_slice()).unwrap();
			assert_eq!(
				map,
				Value::Map(vec![
					(int(1), int(2)),
					(int(3), int(alg)),
					(int(-1), int(2)),
					(int(-2), Value::Bytes(x.clone())),
					(int(-3), Value::Bytes(y.clone())),
				]),
				"{name}"
			);
		}
	}

	/// Used for the throwaway key in a recipient entry, whose alg is in the
	/// entry's header.
	#[test]
	fn the_shape_alone_has_no_alg() {
		let x = vec![1; 48];
		let y = vec![2; 48];

		let bytes = ec2_to_cose_key(
			Curve::P384,
			&[vec![0x04], x.clone(), y.clone()].concat(),
		)
		.unwrap()
		.to_vec()
		.unwrap();

		let map: Value = ciborium::from_reader(bytes.as_slice()).unwrap();
		assert_eq!(
			map,
			Value::Map(vec![
				(int(1), int(2)),
				(int(-1), int(2)),
				(int(-2), Value::Bytes(x)),
				(int(-3), Value::Bytes(y)),
			])
		);
	}

	#[test]
	fn reads_the_cose_wg_key_with_its_alg_and_verifies_its_example() {
		pollster::block_on(async {
			let key = with_alg(
				CoseKeyBuilder::new_ec2_pub_key(
					iana::EllipticCurve::P_384,
					from_base64url(COSE_WG_X),
					from_base64url(COSE_WG_Y),
				)
				.build(),
				iana::Algorithm::ES384,
			);

			let public: SigningKey = from_cose_key(&key).unwrap();

			assert_eq!(public, cose_wg_public_key());
			let sign1 =
				CoseSign1::from_tagged_slice(&from_hex(COSE_WG_SIGN1)).unwrap();
			verify_sign1(&crypto(), &sign1, &public).await.unwrap();
		});
	}

	/// Without its alg, a key could be used for anything, so it's refused.
	#[test]
	fn refuses_a_key_without_an_alg() {
		let key = p384_key();

		let signing = from_cose_key::<SigningKey>(&key);
		let recipient = from_cose_key::<RecipientKey>(&key);

		assert!(matches!(signing, Err(CoseError::UnsupportedAlgorithm)));
		assert!(matches!(recipient, Err(CoseError::UnsupportedAlgorithm)));
	}

	/// The alg decides the kind, so a recipient key can't pass for a signing
	/// key or the other way round.
	#[test]
	fn refuses_a_key_of_the_other_kind() {
		let recipient = with_alg(p384_key(), iana::Algorithm::ECDH_ES_A256KW);
		let signing = with_alg(p384_key(), iana::Algorithm::ES384);

		let as_signing = from_cose_key::<SigningKey>(&recipient);
		let as_recipient = from_cose_key::<RecipientKey>(&signing);

		assert!(matches!(as_signing, Err(CoseError::UnsupportedAlgorithm)));
		assert!(matches!(as_recipient, Err(CoseError::UnsupportedAlgorithm)));
	}

	#[test]
	fn refuses_an_alg_that_isnt_allowed() {
		for alg in [
			iana::Algorithm::ES256,
			iana::Algorithm::ES512,
			iana::Algorithm::EdDSA,
			iana::Algorithm::PS256,
		] {
			let result = from_cose_key::<SigningKey>(&with_alg(p384_key(), alg));
			assert!(
				matches!(result, Err(CoseError::UnsupportedAlgorithm)),
				"{alg:?}"
			);
		}
		for alg in [
			iana::Algorithm::ECDH_ES_A128KW,
			iana::Algorithm::ECDH_SS_A256KW,
			iana::Algorithm::ECDH_ES_HKDF_256,
			iana::Algorithm::A256KW,
		] {
			let result = from_cose_key::<RecipientKey>(&with_alg(p384_key(), alg));
			assert!(
				matches!(result, Err(CoseError::UnsupportedAlgorithm)),
				"{alg:?}"
			);
		}
	}

	#[test]
	fn refuses_an_alg_only_as_text() {
		let mut key = p384_key();
		key.alg = Some(Algorithm::Text("ES384".into()));

		let result = from_cose_key::<SigningKey>(&key);

		assert!(matches!(result, Err(CoseError::UnsupportedAlgorithm)));
	}

	/// With one allowed curve, `from_cose_key` refuses a key on any other for
	/// its curve (see `refuses_a_curve_that_isnt_allowed`) before the curve is
	/// matched to the alg, so only `new` can be given a curve that doesn't fit.
	#[test]
	fn new_refuses_a_signing_alg_on_the_wrong_curve() {
		let public = PublicKey::Ec2(
			Curve::P521,
			[vec![0x04], vec![1; 66], vec![2; 66]].concat(),
		);

		let result = SigningKey::new(public, SignAlg::Es384);

		assert!(matches!(result, Err(CoseError::Invalid(_))));
	}

	#[test]
	fn to_cose_key_refuses_bytes_that_dont_fit_the_curve() {
		let cases: [(&str, Vec<u8>); 6] = [
			("empty", vec![]),
			("prefix only", vec![0x04]),
			("no prefix", vec![1; 96]),
			("compressed point", [vec![0x02], vec![1; 48]].concat()),
			("one byte short", [vec![0x04], vec![1; 95]].concat()),
			("one byte long", [vec![0x04], vec![1; 97]].concat()),
		];
		for (name, bytes) in cases {
			let shape = ec2_to_cose_key(Curve::P384, &bytes);
			let typed = to_cose_key(
				&SigningKey::new(PublicKey::Ec2(Curve::P384, bytes), SignAlg::Es384)
					.unwrap(),
			);
			assert!(matches!(shape, Err(CoseError::Invalid(_))), "{name}");
			assert!(matches!(typed, Err(CoseError::Invalid(_))), "{name}");
		}
	}

	#[test]
	fn refuses_a_key_type_that_isnt_allowed() {
		for kty in [
			iana::KeyType::OKP,
			iana::KeyType::Symmetric,
			iana::KeyType::RSA,
		] {
			let mut key = with_alg(p384_key(), iana::Algorithm::ES384);
			key.kty = KeyType::Assigned(kty);

			let typed = from_cose_key::<SigningKey>(&key);
			let shape = ec2_from_cose_key(&key);

			assert!(matches!(typed, Err(CoseError::UnsupportedKey)), "{kty:?}");
			assert!(matches!(shape, Err(CoseError::UnsupportedKey)), "{kty:?}");
		}
	}

	#[test]
	fn reads_the_shape_on_every_allowed_curve() {
		for curve in Curve::ALLOWED {
			let size = curve.coordinate_size();
			let bytes = [vec![0x04], vec![1; size], vec![2; size]].concat();

			let decoded =
				ec2_from_cose_key(&ec2_to_cose_key(curve, &bytes).unwrap()).unwrap();

			assert_eq!(decoded, PublicKey::Ec2(curve, bytes), "{curve:?}");
		}
	}

	#[test]
	fn refuses_a_curve_that_isnt_allowed() {
		for (curve, size) in [
			(iana::EllipticCurve::P_256, 32),
			(iana::EllipticCurve::P_521, 66),
			(iana::EllipticCurve::Secp256k1, 32),
			(iana::EllipticCurve::BrainpoolP384R1, 48),
			(iana::EllipticCurve::X25519, 32),
			(iana::EllipticCurve::Ed448, 57),
		] {
			let key = ec2_key(vec![
				(-1, int(curve as i64)),
				(-2, Value::Bytes(vec![1; size])),
				(-3, Value::Bytes(vec![2; size])),
			]);

			let shape = ec2_from_cose_key(&key);
			let typed = from_cose_key::<RecipientKey>(&with_alg(
				key,
				iana::Algorithm::ECDH_ES_A256KW,
			));

			assert!(matches!(shape, Err(CoseError::UnsupportedKey)), "{curve:?}");
			assert!(matches!(typed, Err(CoseError::UnsupportedKey)), "{curve:?}");
		}
	}

	#[test]
	fn refuses_a_key_that_carries_its_private_part() {
		let mut key = with_alg(p384_key(), iana::Algorithm::ES384);
		key.params.push((Label::Int(-4), Value::Bytes(vec![3; 48])));

		let shape = ec2_from_cose_key(&key);
		let typed = from_cose_key::<SigningKey>(&key);

		assert!(matches!(shape, Err(CoseError::Invalid(_))));
		assert!(matches!(typed, Err(CoseError::Invalid(_))));
	}

	#[test]
	fn refuses_malformed_parameters() {
		let x = || Value::Bytes(vec![1; 48]);
		let y = || Value::Bytes(vec![2; 48]);
		let p384 = || int(2);
		let cases: Vec<(&str, Vec<(i64, Value)>)> = vec![
			("no crv", vec![(-2, x()), (-3, y())]),
			(
				"crv as text",
				vec![(-1, Value::Text("P-384".into())), (-2, x()), (-3, y())],
			),
			("no x", vec![(-1, p384()), (-3, y())]),
			("no y", vec![(-1, p384()), (-2, x())]),
			(
				"y as a bool (compressed)",
				vec![(-1, p384()), (-2, x()), (-3, Value::Bool(true))],
			),
			("x as an int", vec![(-1, p384()), (-2, int(1)), (-3, y())]),
			(
				"x one byte short",
				vec![(-1, p384()), (-2, Value::Bytes(vec![1; 47])), (-3, y())],
			),
			(
				"x one byte long",
				vec![(-1, p384()), (-2, Value::Bytes(vec![1; 49])), (-3, y())],
			),
			(
				"y one byte short",
				vec![(-1, p384()), (-2, x()), (-3, Value::Bytes(vec![2; 47]))],
			),
			(
				"y one byte long",
				vec![(-1, p384()), (-2, x()), (-3, Value::Bytes(vec![2; 49]))],
			),
			(
				"P-256 sized coordinates",
				vec![
					(-1, p384()),
					(-2, Value::Bytes(vec![1; 32])),
					(-3, Value::Bytes(vec![2; 32])),
				],
			),
		];
		for (name, params) in cases {
			let shape = ec2_from_cose_key(&ec2_key(params.clone()));
			let typed = from_cose_key::<SigningKey>(&with_alg(
				ec2_key(params),
				iana::Algorithm::ES384,
			));
			assert!(matches!(shape, Err(CoseError::Invalid(_))), "{name}");
			assert!(matches!(typed, Err(CoseError::Invalid(_))), "{name}");
		}
	}
}

mod typed_keys {
	use super::*;

	#[test]
	fn generates_a_signing_key_for_its_alg() {
		pollster::block_on(async {
			let crypto = crypto();

			let pair = generate_signing_key(&crypto, SignAlg::Es384).await.unwrap();

			assert_eq!(pair.public.alg(), SignAlg::Es384);
			assert!(matches!(
				pair.public.public(),
				PublicKey::Ec2(Curve::P384, _)
			));
			let signature = crypto
				.sign(SignAlg::Es384, &pair.private, b"data")
				.await
				.unwrap();
			assert!(
				crypto
					.verify(
						SignAlg::Es384,
						pair.public.public().bytes(),
						b"data",
						&signature
					)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn generates_a_recipient_key_on_the_curve_asked_for() {
		pollster::block_on(async {
			let crypto = crypto();
			for curve in Curve::ALLOWED {
				let pair =
					generate_recipient_key(&crypto, KeyAgreementAlg::EcdhEsA256Kw, curve)
						.await
						.unwrap();

				assert_eq!(pair.public.alg(), KeyAgreementAlg::EcdhEsA256Kw);
				let PublicKey::Ec2(got, bytes) = pair.public.public();
				assert_eq!(*got, curve);
				assert_eq!(bytes.len(), 1 + 2 * curve.coordinate_size(), "{curve:?}");
			}
		});
	}

	/// The curve writers use for new keys has to work, or no one could make a
	/// session or a passkey.
	#[test]
	fn generates_a_recipient_key_on_the_current_curve() {
		pollster::block_on(async {
			let pair = generate_recipient_key(
				&crypto(),
				KeyAgreementAlg::CURRENT,
				Curve::CURRENT,
			)
			.await
			.unwrap();

			let PublicKey::Ec2(curve, _) = pair.public.public();
			assert_eq!(*curve, Curve::CURRENT);
		});
	}

	#[test]
	fn a_signing_key_serializes_as_its_cose_key() {
		pollster::block_on(async {
			let key = es384_public(&key(&crypto()).await);

			let bytes = cbor_of(&key);

			assert_eq!(bytes, to_cose_key(&key).unwrap().to_vec().unwrap());
			assert_eq!(
				ciborium::from_reader::<SigningKey, _>(bytes.as_slice()).unwrap(),
				key
			);
		});
	}

	#[test]
	fn a_recipient_key_serializes_as_its_cose_key() {
		pollster::block_on(async {
			let pair = generate_recipient_key(
				&crypto(),
				KeyAgreementAlg::CURRENT,
				Curve::CURRENT,
			)
			.await
			.unwrap();

			let bytes = cbor_of(&pair.public);

			assert_eq!(bytes, to_cose_key(&pair.public).unwrap().to_vec().unwrap());
			assert_eq!(
				ciborium::from_reader::<RecipientKey, _>(bytes.as_slice()).unwrap(),
				pair.public
			);
		});
	}

	/// Deserializing goes through `from_cose_key`, so stored keys get the same
	/// checks as keys in permits.
	#[test]
	fn deserializing_refuses_what_from_cose_key_refuses() {
		let mut private = with_alg(p384_key(), iana::Algorithm::ES384);
		private
			.params
			.push((Label::Int(-4), Value::Bytes(vec![3; 48])));
		let cases: Vec<(&str, Vec<u8>)> = vec![
			("no alg", p384_key().to_vec().unwrap()),
			(
				"a recipient key",
				with_alg(p384_key(), iana::Algorithm::ECDH_ES_A256KW)
					.to_vec()
					.unwrap(),
			),
			("carries its private part", private.to_vec().unwrap()),
			("not a COSE_Key", cbor(&Value::Bytes(vec![4; 97]))),
		];

		for (name, bytes) in cases {
			let result = ciborium::from_reader::<SigningKey, _>(bytes.as_slice());
			assert!(result.is_err(), "{name}");
		}
	}
}

mod encrypt0 {
	use super::*;

	#[test]
	fn round_trips_the_plaintext() {
		pollster::block_on(async {
			let crypto = crypto();
			let bytes = seal(&crypto, b"secret", b"aad").await;

			let opened = decrypt0(&crypto, &bytes, Typ::PrivateKeyV1, &KEY, b"aad")
				.await
				.unwrap();

			assert_eq!(opened, b"secret");
		});
	}

	#[test]
	fn round_trips_an_empty_plaintext() {
		pollster::block_on(async {
			let crypto = crypto();
			let bytes = seal(&crypto, b"", b"").await;

			let opened = decrypt0(&crypto, &bytes, Typ::PrivateKeyV1, &KEY, b"")
				.await
				.unwrap();

			assert!(opened.is_empty());
		});
	}

	#[test]
	fn protects_exactly_alg_and_typ_and_leaves_only_the_iv_unprotected() {
		pollster::block_on(async {
			let bytes = seal(&crypto(), b"secret", b"").await;

			let encrypt0 = CoseEncrypt0::from_tagged_slice(&bytes).unwrap();

			assert_eq!(
				protected_map(&encrypt0.protected),
				Value::Map(vec![
					(int(1), int(3)),
					(int(16), Value::Text(Typ::PrivateKeyV1.as_str().into())),
				])
			);
			assert_eq!(encrypt0.unprotected.iv.len(), 12);
			assert_eq!(
				encrypt0.unprotected,
				HeaderBuilder::new()
					.iv(encrypt0.unprotected.iv.clone())
					.build()
			);
		});
	}

	#[test]
	fn the_ciphertext_is_the_plaintext_plus_a_16_byte_tag() {
		pollster::block_on(async {
			let bytes = seal(&crypto(), b"secret", b"").await;

			let encrypt0 = CoseEncrypt0::from_tagged_slice(&bytes).unwrap();

			let ciphertext = encrypt0.ciphertext.unwrap();
			assert_eq!(ciphertext.len(), b"secret".len() + 16);
			assert_ne!(&ciphertext[..6], b"secret");
		});
	}

	#[test]
	fn uses_a_fresh_iv_each_time() {
		pollster::block_on(async {
			let crypto = crypto();
			let first =
				CoseEncrypt0::from_tagged_slice(&seal(&crypto, b"secret", b"").await)
					.unwrap();
			let second =
				CoseEncrypt0::from_tagged_slice(&seal(&crypto, b"secret", b"").await)
					.unwrap();

			assert_ne!(first.unprotected.iv, second.unprotected.iv);
			assert_ne!(first.ciphertext, second.ciphertext);
		});
	}

	/// Opened with Crypto directly and an AAD built by hand, so it doesn't
	/// only prove that coset agrees with itself.
	#[test]
	fn uses_the_rfc_9052_enc_structure_as_aad() {
		pollster::block_on(async {
			let crypto = crypto();
			let bytes = seal(&crypto, b"secret", b"external").await;
			let encrypt0 = CoseEncrypt0::from_tagged_slice(&bytes).unwrap();

			let aad = cbor(&Value::Array(vec![
				Value::Text("Encrypt0".into()),
				Value::Bytes(encrypt0.protected.original_data.clone().unwrap()),
				Value::Bytes(b"external".to_vec()),
			]));
			let sealed =
				[encrypt0.unprotected.iv, encrypt0.ciphertext.unwrap()].concat();

			assert_eq!(
				crypto
					.decrypt(EncryptAlg::A256Gcm, &KEY, &sealed, &aad)
					.await
					.unwrap(),
				b"secret"
			);
		});
	}

	#[test]
	fn opens_the_cose_wg_a256gcm_example() {
		pollster::block_on(async {
			let encrypt0 =
				CoseEncrypt0::from_tagged_slice(&from_hex(COSE_WG_ENCRYPT0)).unwrap();

			let aad = enc_structure_data(
				EncryptionContext::CoseEncrypt0,
				encrypt0.protected.clone(),
				&[],
			);
			assert_eq!(aad, from_hex(COSE_WG_ENCRYPT0_AAD));

			let sealed =
				[encrypt0.unprotected.iv, encrypt0.ciphertext.unwrap()].concat();
			let opened = crypto()
				.decrypt(
					EncryptAlg::A256Gcm,
					&from_hex(COSE_WG_ENCRYPT0_KEY),
					&sealed,
					&aad,
				)
				.await
				.unwrap();
			assert_eq!(opened, b"This is the content.");
		});
	}

	/// It's valid COSE, but not ours: it has no typ.
	#[test]
	fn refuses_the_cose_wg_example_for_its_missing_typ() {
		pollster::block_on(async {
			let result = decrypt0(
				&crypto(),
				&from_hex(COSE_WG_ENCRYPT0),
				Typ::PrivateKeyV1,
				&from_hex(COSE_WG_ENCRYPT0_KEY),
				&[],
			)
			.await;

			assert!(matches!(result, Err(CoseError::UnsupportedTyp)));
		});
	}

	#[test]
	fn refuses_another_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let bytes = seal(&crypto, b"secret", b"").await;

			let result =
				decrypt0(&crypto, &bytes, Typ::PrivateKeyV1, &[8; 32], b"").await;

			assert!(matches!(result, Err(CoseError::DecryptFailed)));
		});
	}

	#[test]
	fn refuses_other_external_aad() {
		pollster::block_on(async {
			let crypto = crypto();
			let bytes = seal(&crypto, b"secret", b"one").await;

			for aad in [&b"two"[..], &b""[..]] {
				let result =
					decrypt0(&crypto, &bytes, Typ::PrivateKeyV1, &KEY, aad).await;
				assert!(matches!(result, Err(CoseError::DecryptFailed)), "{aad:?}");
			}
		});
	}

	#[test]
	fn refuses_a_changed_ciphertext() {
		pollster::block_on(async {
			let crypto = crypto();
			let mut encrypt0 =
				CoseEncrypt0::from_tagged_slice(&seal(&crypto, b"secret", b"").await)
					.unwrap();
			encrypt0.ciphertext.as_mut().unwrap()[0] ^= 1;

			let result = decrypt0(
				&crypto,
				&encrypt0.to_tagged_vec().unwrap(),
				Typ::PrivateKeyV1,
				&KEY,
				b"",
			)
			.await;

			assert!(matches!(result, Err(CoseError::DecryptFailed)));
		});
	}

	#[test]
	fn refuses_a_truncated_tag() {
		pollster::block_on(async {
			let crypto = crypto();
			let mut encrypt0 =
				CoseEncrypt0::from_tagged_slice(&seal(&crypto, b"secret", b"").await)
					.unwrap();
			encrypt0.ciphertext.as_mut().unwrap().pop();

			let result = decrypt0(
				&crypto,
				&encrypt0.to_tagged_vec().unwrap(),
				Typ::PrivateKeyV1,
				&KEY,
				b"",
			)
			.await;

			assert!(matches!(result, Err(CoseError::DecryptFailed)));
		});
	}

	#[test]
	fn refuses_a_changed_iv() {
		pollster::block_on(async {
			let crypto = crypto();
			let mut encrypt0 =
				CoseEncrypt0::from_tagged_slice(&seal(&crypto, b"secret", b"").await)
					.unwrap();
			encrypt0.unprotected.iv[0] ^= 1;

			let result = decrypt0(
				&crypto,
				&encrypt0.to_tagged_vec().unwrap(),
				Typ::PrivateKeyV1,
				&KEY,
				b"",
			)
			.await;

			assert!(matches!(result, Err(CoseError::DecryptFailed)));
		});
	}

	/// The protected header is in the AAD, so adding to it breaks decryption.
	#[test]
	fn refuses_a_changed_protected_header() {
		pollster::block_on(async {
			let crypto = crypto();
			let mut encrypt0 =
				CoseEncrypt0::from_tagged_slice(&seal(&crypto, b"secret", b"").await)
					.unwrap();
			let mut header = encrypt0.protected.header.clone();
			header
				.rest
				.push((Label::Int(-65537), Value::Bytes(vec![1])));
			encrypt0.protected = ProtectedHeader {
				original_data: None,
				header,
			};

			let result = decrypt0(
				&crypto,
				&encrypt0.to_tagged_vec().unwrap(),
				Typ::PrivateKeyV1,
				&KEY,
				b"",
			)
			.await;

			assert!(matches!(result, Err(CoseError::DecryptFailed)));
		});
	}

	#[test]
	fn refuses_every_other_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let bytes = seal(&crypto, b"secret", b"").await;

			for typ in [Typ::StepV1, Typ::PermitV1, Typ::DataV1, Typ::EncryptedV1] {
				let result = decrypt0(&crypto, &bytes, typ, &KEY, b"").await;
				assert!(matches!(result, Err(CoseError::UnsupportedTyp)), "{typ:?}");
			}
		});
	}

	#[test]
	fn refuses_a_typ_only_in_the_unprotected_header() {
		pollster::block_on(async {
			let protected = HeaderBuilder::new()
				.algorithm(iana::Algorithm::A256GCM)
				.build();
			let unprotected = HeaderBuilder::new()
				.iv(vec![0; 12])
				.value(16, Value::Text(Typ::PrivateKeyV1.as_str().into()))
				.build();
			let bytes = raw_encrypt0(protected, unprotected, Some(vec![0; 32]));

			let result =
				decrypt0(&crypto(), &bytes, Typ::PrivateKeyV1, &KEY, b"").await;

			assert!(matches!(result, Err(CoseError::UnsupportedTyp)));
		});
	}

	#[test]
	fn refuses_an_algorithm_that_isnt_allowed() {
		pollster::block_on(async {
			for alg in [
				iana::Algorithm::A128GCM,
				iana::Algorithm::A192GCM,
				iana::Algorithm::ChaCha20Poly1305,
				iana::Algorithm::A256KW,
				iana::Algorithm::Direct,
			] {
				let protected = HeaderBuilder::new()
					.algorithm(alg)
					.value(16, Value::Text(Typ::PrivateKeyV1.as_str().into()))
					.build();
				let unprotected = HeaderBuilder::new().iv(vec![0; 12]).build();
				let bytes = raw_encrypt0(protected, unprotected, Some(vec![0; 32]));

				let result =
					decrypt0(&crypto(), &bytes, Typ::PrivateKeyV1, &KEY, b"").await;

				assert!(
					matches!(result, Err(CoseError::UnsupportedAlgorithm)),
					"{alg:?}"
				);
			}
		});
	}

	#[test]
	fn refuses_a_missing_algorithm() {
		pollster::block_on(async {
			let unprotected = HeaderBuilder::new().iv(vec![0; 12]).build();
			let bytes = raw_encrypt0(typ_only(), unprotected, Some(vec![0; 32]));

			let result =
				decrypt0(&crypto(), &bytes, Typ::PrivateKeyV1, &KEY, b"").await;

			assert!(matches!(result, Err(CoseError::UnsupportedAlgorithm)));
		});
	}

	#[test]
	fn refuses_an_algorithm_only_in_the_unprotected_header() {
		pollster::block_on(async {
			let unprotected = HeaderBuilder::new()
				.algorithm(iana::Algorithm::A256GCM)
				.iv(vec![0; 12])
				.build();
			let bytes = raw_encrypt0(typ_only(), unprotected, Some(vec![0; 32]));

			let result =
				decrypt0(&crypto(), &bytes, Typ::PrivateKeyV1, &KEY, b"").await;

			assert!(matches!(result, Err(CoseError::UnsupportedAlgorithm)));
		});
	}

	#[test]
	fn refuses_an_iv_of_the_wrong_length() {
		pollster::block_on(async {
			for len in [0, 11, 13, 16] {
				let unprotected = HeaderBuilder::new().iv(vec![0; len]).build();
				let bytes = raw_encrypt0(a256gcm(), unprotected, Some(vec![0; 32]));

				let result =
					decrypt0(&crypto(), &bytes, Typ::PrivateKeyV1, &KEY, b"").await;

				assert!(matches!(result, Err(CoseError::Invalid(_))), "{len} bytes");
			}
		});
	}

	#[test]
	fn refuses_a_missing_ciphertext() {
		pollster::block_on(async {
			let unprotected = HeaderBuilder::new().iv(vec![0; 12]).build();
			let bytes = raw_encrypt0(a256gcm(), unprotected, None);

			let result =
				decrypt0(&crypto(), &bytes, Typ::PrivateKeyV1, &KEY, b"").await;

			assert!(matches!(result, Err(CoseError::Invalid(_))));
		});
	}

	#[test]
	fn refuses_a_key_of_the_wrong_length() {
		pollster::block_on(async {
			let crypto = crypto();
			let bytes = seal(&crypto, b"secret", b"").await;

			for len in [0, 16, 31, 33] {
				let sealed = encrypt0(
					&crypto,
					EncryptAlg::A256Gcm,
					Typ::PrivateKeyV1,
					&vec![7; len],
					b"secret",
					b"",
				)
				.await;
				assert!(
					matches!(sealed, Err(CoseError::Invalid(_))),
					"encrypt, {len} bytes"
				);

				let opened =
					decrypt0(&crypto, &bytes, Typ::PrivateKeyV1, &vec![7; len], b"")
						.await;
				assert!(
					matches!(opened, Err(CoseError::Invalid(_))),
					"decrypt, {len} bytes"
				);
			}
		});
	}

	#[test]
	fn refuses_anything_that_isnt_a_cose_encrypt0() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = key(&crypto).await;
			let sign1 = create_sign1(
				&crypto,
				SignAlg::Es384,
				Typ::PrivateKeyV1,
				vec![],
				vec![],
				&key.private,
			)
			.await
			.unwrap();
			let cases: [(&str, Vec<u8>); 4] = [
				("empty", vec![]),
				("garbage", b"not cbor".to_vec()),
				("a map", cbor(&Value::Map(vec![]))),
				("a COSE_Sign1", sign1),
			];

			for (name, bytes) in cases {
				let result =
					decrypt0(&crypto, &bytes, Typ::PrivateKeyV1, &KEY, b"").await;
				assert!(matches!(result, Err(CoseError::Invalid(_))), "{name}");
			}
		});
	}
}

mod kek {
	use crate::algorithms::HkdfHash;

	use super::*;

	#[test]
	fn derives_the_cose_wg_kek() {
		pollster::block_on(async {
			let protected = cose_wg_recipient_protected();

			let derived = kek(
				&crypto(),
				KeyAgreementAlg::EcdhEsA256Kw,
				&from_hex(COSE_WG_ECDH_SECRET),
				&protected,
			)
			.await
			.unwrap();

			assert_eq!(derived, from_hex(COSE_WG_KEK));
		});
	}

	/// Pins the context to the RFC 9053 bytes the example used, so a
	/// change in coset's encoding can't go unnoticed.
	#[test]
	fn the_cose_wg_context_is_hkdf_info() {
		pollster::block_on(async {
			let crypto = crypto();

			let by_hand = crypto
				.hkdf(
					HkdfHash::Sha256,
					&from_hex(COSE_WG_ECDH_SECRET),
					&[],
					&from_hex(COSE_WG_KDF_CONTEXT),
				)
				.await
				.unwrap();

			assert_eq!(by_hand, from_hex(COSE_WG_KEK));
		});
	}

	/// The recipient's protected header is bound in, so its alg can't be
	/// swapped without changing the KEK.
	#[test]
	fn another_protected_header_gives_another_kek() {
		pollster::block_on(async {
			let crypto = crypto();
			let secret = from_hex(COSE_WG_ECDH_SECRET);
			let other = ProtectedHeader {
				original_data: None,
				header: HeaderBuilder::new()
					.algorithm(iana::Algorithm::ECDH_ES_A128KW)
					.build(),
			};

			let derived =
				kek(&crypto, KeyAgreementAlg::EcdhEsA256Kw, &secret, &other)
					.await
					.unwrap();

			assert_ne!(derived, from_hex(COSE_WG_KEK));
		});
	}

	#[test]
	fn another_secret_gives_another_kek() {
		pollster::block_on(async {
			let derived = kek(
				&crypto(),
				KeyAgreementAlg::EcdhEsA256Kw,
				&[0; 32],
				&cose_wg_recipient_protected(),
			)
			.await
			.unwrap();

			assert_ne!(derived, from_hex(COSE_WG_KEK));
		});
	}

	#[test]
	fn is_the_length_the_algorithm_needs() {
		pollster::block_on(async {
			let derived = kek(
				&crypto(),
				KeyAgreementAlg::EcdhEsA256Kw,
				&[1; 32],
				&cose_wg_recipient_protected(),
			)
			.await
			.unwrap();

			assert_eq!(derived.len(), KeyAgreementAlg::EcdhEsA256Kw.kek_len());
		});
	}
}

mod encrypt {
	use super::*;

	#[test]
	fn every_recipient_can_open_it() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let b = ecdh_key(&crypto).await;
			let bytes =
				seal_for(&crypto, &[(b"a", &a), (b"b", &b)], b"secret", b"aad").await;

			for (kid, key) in [(&b"a"[..], &a), (&b"b"[..], &b)] {
				let opened = open(&crypto, &bytes, kid, key, b"aad").await.unwrap();
				assert_eq!(opened, b"secret", "{kid:?}");
			}
		});
	}

	#[test]
	fn round_trips_an_empty_plaintext() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"", b"").await;

			assert!(
				open(&crypto, &bytes, b"a", &a, b"")
					.await
					.unwrap()
					.is_empty()
			);
		});
	}

	#[test]
	fn protects_exactly_alg_and_typ_and_leaves_only_the_iv_unprotected() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;

			let encrypt = CoseEncrypt::from_tagged_slice(&bytes).unwrap();

			assert_eq!(
				protected_map(&encrypt.protected),
				Value::Map(vec![
					(int(1), int(3)),
					(int(16), Value::Text(Typ::EncryptedV1.as_str().into())),
				])
			);
			assert_eq!(encrypt.unprotected.iv.len(), 12);
			assert_eq!(
				encrypt.unprotected,
				HeaderBuilder::new()
					.iv(encrypt.unprotected.iv.clone())
					.build()
			);
			assert_eq!(encrypt.ciphertext.unwrap().len(), b"secret".len() + 16);
		});
	}

	#[test]
	fn a_recipient_entry_holds_alg_kid_and_its_throwaway_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;

			let entry = CoseEncrypt::from_tagged_slice(&bytes)
				.unwrap()
				.recipients
				.remove(0);

			assert_eq!(
				protected_map(&entry.protected),
				Value::Map(vec![(int(1), int(-31))])
			);
			assert_eq!(entry.unprotected.key_id, b"a");
			let labels: Vec<_> = entry
				.unprotected
				.rest
				.iter()
				.map(|(l, _)| l.clone())
				.collect();
			assert_eq!(labels, vec![Label::Int(EPHEMERAL_KEY)]);
			assert!(matches!(
				ephemeral_of(&entry),
				PublicKey::Ec2(Curve::P384, _)
			));
			// shape only: the entry's protected header already names the alg
			let ephemeral = header_value(&entry.unprotected, EPHEMERAL_KEY).unwrap();
			let Value::Map(params) = ephemeral else {
				panic!("the throwaway key isn't a map");
			};
			let labels: Vec<_> = params.iter().map(|(l, _)| l.clone()).collect();
			assert_eq!(labels, vec![int(1), int(-1), int(-2), int(-3)]);
			assert!(entry.recipients.is_empty());
			assert_eq!(entry.ciphertext.unwrap().len(), 40);
		});
	}

	/// A KEM can't share one encapsulation between recipients, so ECDH
	/// doesn't either.
	#[test]
	fn each_recipient_gets_its_own_throwaway_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let b = ecdh_key(&crypto).await;
			let bytes =
				seal_for(&crypto, &[(b"a", &a), (b"b", &b)], b"secret", b"").await;

			let entries = CoseEncrypt::from_tagged_slice(&bytes).unwrap().recipients;

			assert_ne!(ephemeral_of(&entries[0]), ephemeral_of(&entries[1]));
		});
	}

	#[test]
	fn all_recipients_share_one_content_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let b = ecdh_key(&crypto).await;
			let bytes =
				seal_for(&crypto, &[(b"a", &a), (b"b", &b)], b"secret", b"").await;

			let (cek_a, _) = open_by_hand(&crypto, &bytes, 0, &a, b"").await;
			let (cek_b, _) = open_by_hand(&crypto, &bytes, 1, &b, b"").await;

			assert_eq!(cek_a, cek_b);
			assert_eq!(cek_a.len(), 32);
		});
	}

	#[test]
	fn uses_a_fresh_content_key_and_iv_each_time() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let first = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;
			let second = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;

			let (cek_1, _) = open_by_hand(&crypto, &first, 0, &a, b"").await;
			let (cek_2, _) = open_by_hand(&crypto, &second, 0, &a, b"").await;

			assert_ne!(cek_1, cek_2);
			assert_ne!(
				CoseEncrypt::from_tagged_slice(&first)
					.unwrap()
					.unprotected
					.iv,
				CoseEncrypt::from_tagged_slice(&second)
					.unwrap()
					.unprotected
					.iv
			);
		});
	}

	/// Opened with Crypto directly, with the KDF context and both AADs built
	/// by hand, so it doesn't only prove that coset agrees with itself.
	#[test]
	fn follows_rfc_9052_and_rfc_9053() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes =
				seal_for(&crypto, &[(b"a", &a)], b"secret", b"external").await;

			let (_, plaintext) =
				open_by_hand(&crypto, &bytes, 0, &a, b"external").await;

			assert_eq!(plaintext, b"secret");
		});
	}

	#[test]
	fn refuses_to_encrypt_for_nobody() {
		pollster::block_on(async {
			let result = encrypt(
				&crypto(),
				EncryptAlg::A256Gcm,
				Typ::EncryptedV1,
				&[],
				b"secret",
				b"",
			)
			.await;

			assert!(matches!(result, Err(CoseError::Invalid(_))));
		});
	}

	#[test]
	fn refuses_a_kid_with_no_entry() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;

			for kid in [&b"b"[..], &b""[..], &b"aa"[..]] {
				let result = open(&crypto, &bytes, kid, &a, b"").await;
				assert!(matches!(result, Err(CoseError::NoRecipient)), "{kid:?}");
			}
		});
	}

	#[test]
	fn refuses_another_private_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let b = ecdh_key(&crypto).await;
			let bytes =
				seal_for(&crypto, &[(b"a", &a), (b"b", &b)], b"secret", b"").await;

			let result = open(&crypto, &bytes, b"a", &b, b"").await;

			assert!(matches!(result, Err(CoseError::DecryptFailed)));
		});
	}

	#[test]
	fn refuses_other_external_aad() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"one").await;

			for aad in [&b"two"[..], &b""[..]] {
				let result = open(&crypto, &bytes, b"a", &a, aad).await;
				assert!(matches!(result, Err(CoseError::DecryptFailed)), "{aad:?}");
			}
		});
	}

	#[test]
	fn refuses_tampering() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let other = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;
			let other_ephemeral = ec2_to_cose_key(Curve::P384, &other.public)
				.unwrap()
				.to_cbor_value()
				.unwrap();
			let cases: Vec<(&str, Box<dyn Fn(&mut CoseEncrypt)>)> = vec![
				(
					"ciphertext",
					Box::new(|e: &mut CoseEncrypt| {
						e.ciphertext.as_mut().unwrap()[0] ^= 1
					}),
				),
				(
					"iv",
					Box::new(|e: &mut CoseEncrypt| e.unprotected.iv[0] ^= 1),
				),
				(
					"outer protected header",
					Box::new(|e: &mut CoseEncrypt| {
						let mut header = e.protected.header.clone();
						header
							.rest
							.push((Label::Int(-65537), Value::Bytes(vec![1])));
						e.protected = unencoded(header);
					}),
				),
				(
					"wrapped key",
					Box::new(|e: &mut CoseEncrypt| {
						e.recipients[0].ciphertext.as_mut().unwrap()[0] ^= 1
					}),
				),
				(
					"recipient protected header",
					Box::new(|e: &mut CoseEncrypt| {
						let mut header = e.recipients[0].protected.header.clone();
						header
							.rest
							.push((Label::Int(-65537), Value::Bytes(vec![1])));
						e.recipients[0].protected = unencoded(header);
					}),
				),
				(
					"throwaway key",
					Box::new(move |e: &mut CoseEncrypt| {
						set_ephemeral(&mut e.recipients[0], other_ephemeral.clone());
					}),
				),
			];

			for (name, tamper) in cases {
				let mut encrypt = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
				tamper(&mut encrypt);

				let result =
					open(&crypto, &encrypt.to_tagged_vec().unwrap(), b"a", &a, b"").await;

				assert!(matches!(result, Err(CoseError::DecryptFailed)), "{name}");
			}
		});
	}

	/// The kid isn't bound to the entry, but a swapped one only points the
	/// reader at an entry its key can't open.
	#[test]
	fn refuses_swapped_kids() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let b = ecdh_key(&crypto).await;
			let bytes =
				seal_for(&crypto, &[(b"a", &a), (b"b", &b)], b"secret", b"").await;
			let mut encrypt = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
			encrypt.recipients[0].unprotected.key_id = b"b".to_vec();
			encrypt.recipients[1].unprotected.key_id = b"a".to_vec();

			let result =
				open(&crypto, &encrypt.to_tagged_vec().unwrap(), b"a", &a, b"").await;

			assert!(matches!(result, Err(CoseError::DecryptFailed)));
		});
	}

	#[test]
	fn refuses_every_other_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;

			for typ in [Typ::StepV1, Typ::PermitV1, Typ::DataV1, Typ::PrivateKeyV1] {
				let result = decrypt(&crypto, &bytes, typ, b"a", &a.private, b"").await;
				assert!(matches!(result, Err(CoseError::UnsupportedTyp)), "{typ:?}");
			}
		});
	}

	#[test]
	fn refuses_another_version_as_an_unsupported_version() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;
			let mut encrypt = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
			let mut header = encrypt.protected.header.clone();
			header.rest = vec![(
				Label::Int(16),
				Value::Text(Typ::EncryptedV1.as_str().replace("v=1", "v=2")),
			)];
			encrypt.protected = unencoded(header);

			let result =
				open(&crypto, &encrypt.to_tagged_vec().unwrap(), b"a", &a, b"").await;

			assert!(matches!(result, Err(CoseError::UnsupportedVersion(2))));
		});
	}

	#[test]
	fn refuses_a_content_algorithm_that_isnt_allowed() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;

			for alg in [iana::Algorithm::A128GCM, iana::Algorithm::ChaCha20Poly1305] {
				let mut encrypt = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
				let mut header = encrypt.protected.header.clone();
				header.alg = Some(Algorithm::Assigned(alg));
				encrypt.protected = unencoded(header);

				let result =
					open(&crypto, &encrypt.to_tagged_vec().unwrap(), b"a", &a, b"").await;

				assert!(
					matches!(result, Err(CoseError::UnsupportedAlgorithm)),
					"{alg:?}"
				);
			}
		});
	}

	#[test]
	fn refuses_a_recipient_algorithm_that_isnt_allowed() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;

			for alg in [
				iana::Algorithm::ECDH_ES_A128KW,
				iana::Algorithm::ECDH_SS_A256KW,
				iana::Algorithm::ECDH_ES_HKDF_256,
				iana::Algorithm::A256KW,
				iana::Algorithm::Direct,
			] {
				let mut encrypt = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
				encrypt.recipients[0].protected =
					unencoded(HeaderBuilder::new().algorithm(alg).build());

				let result =
					open(&crypto, &encrypt.to_tagged_vec().unwrap(), b"a", &a, b"").await;

				assert!(
					matches!(result, Err(CoseError::UnsupportedAlgorithm)),
					"{alg:?}"
				);
			}
		});
	}

	#[test]
	fn refuses_a_recipient_algorithm_only_in_the_unprotected_header() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;
			let mut encrypt = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
			encrypt.recipients[0].protected = unencoded(Header::default());
			encrypt.recipients[0].unprotected.alg =
				Some(Algorithm::Assigned(iana::Algorithm::ECDH_ES_A256KW));

			let result =
				open(&crypto, &encrypt.to_tagged_vec().unwrap(), b"a", &a, b"").await;

			assert!(matches!(result, Err(CoseError::UnsupportedAlgorithm)));
		});
	}

	#[test]
	fn refuses_a_bad_throwaway_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;
			let with_private = {
				let mut key = p384_key();
				key.params.push((Label::Int(-4), Value::Bytes(vec![3; 48])));
				key.to_cbor_value().unwrap()
			};
			let cases: Vec<(&str, Option<Value>)> = vec![
				("missing", None),
				("not a COSE_Key", Some(Value::Bytes(a.public.clone()))),
				("carries its private part", Some(with_private)),
				// Comes from the sender, so it's bad input, not an internal error.
				("off the curve", Some(p384_key().to_cbor_value().unwrap())),
			];

			for (name, value) in cases {
				let mut encrypt = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
				match value {
					Some(value) => set_ephemeral(&mut encrypt.recipients[0], value),
					None => encrypt.recipients[0]
						.unprotected
						.rest
						.retain(|(l, _)| *l != Label::Int(EPHEMERAL_KEY)),
				}

				let result =
					open(&crypto, &encrypt.to_tagged_vec().unwrap(), b"a", &a, b"").await;

				assert!(matches!(result, Err(CoseError::Invalid(_))), "{name}");
			}
		});
	}

	#[test]
	fn refuses_a_throwaway_key_on_a_curve_that_isnt_allowed() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;
			let secp256k1 = ec2_key(vec![
				(-1, int(iana::EllipticCurve::Secp256k1 as i64)),
				(-2, Value::Bytes(vec![1; 32])),
				(-3, Value::Bytes(vec![2; 32])),
			]);
			let mut encrypt = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
			set_ephemeral(
				&mut encrypt.recipients[0],
				secp256k1.to_cbor_value().unwrap(),
			);

			let result =
				open(&crypto, &encrypt.to_tagged_vec().unwrap(), b"a", &a, b"").await;

			assert!(matches!(result, Err(CoseError::UnsupportedKey)));
		});
	}

	#[test]
	fn refuses_a_throwaway_key_that_isnt_ec2() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;
			let mut okp = p384_key();
			okp.kty = KeyType::Assigned(iana::KeyType::OKP);
			let mut encrypt = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
			set_ephemeral(&mut encrypt.recipients[0], okp.to_cbor_value().unwrap());

			let result =
				open(&crypto, &encrypt.to_tagged_vec().unwrap(), b"a", &a, b"").await;

			assert!(matches!(result, Err(CoseError::UnsupportedKey)));
		});
	}

	#[test]
	fn refuses_a_missing_wrapped_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;
			let mut encrypt = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
			encrypt.recipients[0].ciphertext = None;

			let result =
				open(&crypto, &encrypt.to_tagged_vec().unwrap(), b"a", &a, b"").await;

			assert!(matches!(result, Err(CoseError::Invalid(_))));
		});
	}

	#[test]
	fn refuses_an_iv_of_the_wrong_length() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;

			for len in [0, 11, 13, 16] {
				let mut encrypt = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
				encrypt.unprotected.iv = vec![0; len];

				let result =
					open(&crypto, &encrypt.to_tagged_vec().unwrap(), b"a", &a, b"").await;

				assert!(matches!(result, Err(CoseError::Invalid(_))), "{len} bytes");
			}
		});
	}

	#[test]
	fn refuses_a_missing_ciphertext() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let bytes = seal_for(&crypto, &[(b"a", &a)], b"secret", b"").await;
			let mut encrypt = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
			encrypt.ciphertext = None;

			let result =
				open(&crypto, &encrypt.to_tagged_vec().unwrap(), b"a", &a, b"").await;

			assert!(matches!(result, Err(CoseError::Invalid(_))));
		});
	}

	#[test]
	fn refuses_anything_that_isnt_a_cose_encrypt() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = ecdh_key(&crypto).await;
			let cases: [(&str, Vec<u8>); 4] = [
				("empty", vec![]),
				("garbage", b"not cbor".to_vec()),
				("a map", cbor(&Value::Map(vec![]))),
				("a COSE_Encrypt0", seal(&crypto, b"secret", b"").await),
			];

			for (name, bytes) in cases {
				let result = open(&crypto, &bytes, b"a", &a, b"").await;
				assert!(matches!(result, Err(CoseError::Invalid(_))), "{name}");
			}
		});
	}
}

/// HPKE (RFC 9180), base mode, with DHKEM(P-384, HKDF-SHA384), HKDF-SHA384
/// and AES-256-GCM, as COSE-HPKE's HPKE-1-KE uses it to seal a CEK.
mod hpke_cek {
	use p256::pkcs8::EncodePrivateKey;
	use p384::elliptic_curve::sec1::ToEncodedPoint;
	use p384::pkcs8::DecodePrivateKey;

	use super::*;

	/// RFC 9180 §7.1, DHKEM(P-384, HKDF-SHA384): Nenc.
	const N_ENC: usize = 97;
	/// RFC 9180 §7.3, AES-256-GCM: Nk and Nt.
	const N_K: usize = 32;
	const N_T: usize = 16;

	#[test]
	fn opens_what_it_sealed() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = ecdh_key(&crypto).await;
			let cek = [7; N_K];

			let (enc, sealed) =
				seal_cek(&hpke_recipient(&key), b"info", &cek).unwrap();
			let opened = open_cek(&key.private, &enc, b"info", &sealed).unwrap();

			assert_eq!(opened, cek);
		});
	}

	/// SerializePublicKey (RFC 9180 §7.1.1) is the uncompressed SEC1 point.
	#[test]
	fn enc_is_an_uncompressed_p384_point() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = ecdh_key(&crypto).await;

			let (enc, _) =
				seal_cek(&hpke_recipient(&key), b"info", &[7; N_K]).unwrap();

			assert_eq!(enc.len(), N_ENC);
			assert_eq!(enc[0], 0x04);
			assert!(p384::PublicKey::from_sec1_bytes(&enc).is_ok());
		});
	}

	/// The AEAD adds its Nt-byte tag and nothing else.
	#[test]
	fn the_sealed_cek_is_the_cek_plus_the_tag() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = ecdh_key(&crypto).await;

			let (_, sealed) =
				seal_cek(&hpke_recipient(&key), b"info", &[7; N_K]).unwrap();

			assert_eq!(sealed.len(), N_K + N_T);
			assert!(!contains(&sealed, &[7; N_K]));
		});
	}

	/// Encap makes a fresh ephemeral key each time (RFC 9180 §4.1).
	#[test]
	fn seals_with_a_fresh_ephemeral_key_each_time() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = ecdh_key(&crypto).await;
			let recipient = hpke_recipient(&key);

			let (enc_a, sealed_a) = seal_cek(&recipient, b"info", &[7; N_K]).unwrap();
			let (enc_b, sealed_b) = seal_cek(&recipient, b"info", &[7; N_K]).unwrap();

			assert_ne!(enc_a, enc_b);
			assert_ne!(sealed_a, sealed_b);
		});
	}

	/// `info` goes into the key schedule (RFC 9180 §5.1), which is how
	/// COSE-HPKE binds the Recipient_structure.
	#[test]
	fn refuses_another_info() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = ecdh_key(&crypto).await;
			let (enc, sealed) =
				seal_cek(&hpke_recipient(&key), b"info", &[7; N_K]).unwrap();

			for info in [&b""[..], b"inf", b"info!", b"INFO"] {
				let result = open_cek(&key.private, &enc, info, &sealed);
				assert!(matches!(result, Err(CoseError::DecryptFailed)), "{info:?}");
			}
		});
	}

	#[test]
	fn refuses_another_recipients_private_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = ecdh_key(&crypto).await;
			let other = ecdh_key(&crypto).await;
			let (enc, sealed) =
				seal_cek(&hpke_recipient(&key), b"info", &[7; N_K]).unwrap();

			let result = open_cek(&other.private, &enc, b"info", &sealed);

			assert!(matches!(result, Err(CoseError::DecryptFailed)));
		});
	}

	#[test]
	fn refuses_any_changed_byte_of_the_sealed_cek() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = ecdh_key(&crypto).await;
			let (enc, sealed) =
				seal_cek(&hpke_recipient(&key), b"info", &[7; N_K]).unwrap();

			for i in 0..sealed.len() {
				let mut changed = sealed.clone();
				changed[i] ^= 1;
				let result = open_cek(&key.private, &enc, b"info", &changed);
				assert!(matches!(result, Err(CoseError::DecryptFailed)), "byte {i}");
			}
		});
	}

	#[test]
	fn refuses_a_truncated_or_extended_sealed_cek() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = ecdh_key(&crypto).await;
			let (enc, sealed) =
				seal_cek(&hpke_recipient(&key), b"info", &[7; N_K]).unwrap();

			for changed in [
				vec![],
				sealed[..N_T].to_vec(),
				sealed[..sealed.len() - 1].to_vec(),
				[sealed.as_slice(), &[0]].concat(),
			] {
				let result = open_cek(&key.private, &enc, b"info", &changed);
				assert!(
					matches!(result, Err(CoseError::DecryptFailed)),
					"{} bytes",
					changed.len()
				);
			}
		});
	}

	/// The enc comes from the sender, so a bad one is bad input. P-384 enc
	/// must pass public key validation (RFC 9180 §7.1.4).
	#[test]
	fn refuses_a_bad_enc() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = ecdh_key(&crypto).await;
			let (enc, sealed) =
				seal_cek(&hpke_recipient(&key), b"info", &[7; N_K]).unwrap();
			let compressed = p384::PublicKey::from_sec1_bytes(&enc)
				.unwrap()
				.to_encoded_point(true)
				.as_bytes()
				.to_vec();

			let cases: [(&str, Vec<u8>); 6] = [
				("empty", vec![]),
				("the point at infinity", vec![0x00]),
				("one byte short", enc[..N_ENC - 1].to_vec()),
				("one byte long", [enc.as_slice(), &[0]].concat()),
				("compressed", compressed),
				("off the curve", [vec![0x04], vec![1; N_ENC - 1]].concat()),
			];

			for (name, bad) in cases {
				let result = open_cek(&key.private, &bad, b"info", &sealed);
				assert!(matches!(result, Err(CoseError::Invalid(_))), "{name}");
			}
		});
	}

	/// Our own stored key, so a bad one is an internal error, not bad input.
	#[test]
	fn refuses_a_private_key_that_isnt_pkcs8_p384() {
		pollster::block_on(async {
			let crypto = crypto();
			let key = ecdh_key(&crypto).await;
			let (enc, sealed) =
				seal_cek(&hpke_recipient(&key), b"info", &[7; N_K]).unwrap();
			let p256 = p256::SecretKey::random(&mut rand::rngs::OsRng)
				.to_pkcs8_der()
				.unwrap()
				.as_bytes()
				.to_vec();
			let raw_scalar = p384::SecretKey::from_pkcs8_der(&key.private)
				.unwrap()
				.to_bytes()
				.to_vec();

			let cases: [(&str, Vec<u8>); 4] = [
				("empty", vec![]),
				("garbage", b"not a key".to_vec()),
				("a raw scalar", raw_scalar),
				("PKCS#8 on P-256", p256),
			];

			for (name, private) in cases {
				let result = open_cek(&private, &enc, b"info", &sealed);
				assert!(matches!(result, Err(CoseError::Crypto(_))), "{name}");
			}
		});
	}

	/// The recipient key comes from a step or permit, so a bad one is bad
	/// input. P-384 keys must pass public key validation (RFC 9180 §7.1.4).
	#[test]
	fn refuses_a_recipient_key_off_the_curve() {
		let off_curve = RecipientKey::new(
			PublicKey::Ec2(Curve::P384, [vec![0x04], vec![1; N_ENC - 1]].concat()),
			KeyAgreementAlg::EcdhEsA256Kw,
		)
		.unwrap();

		let result = seal_cek(&off_curve, b"info", &[7; N_K]);

		assert!(matches!(result, Err(CoseError::Invalid(_))));
	}
}

/// From cose-wg/Examples, ecdh-wrap-examples/p256-wrap-256-01.json. Only the
/// KEK step is checked, which doesn't depend on the curve, and cose-wg has no
/// P-384 wrap example.
const COSE_WG_ECDH_SECRET: &str =
	"8BED545F07A7F39BD7179403C94E7D9862D0A5630217C289B8B4D953490D6D9E";
const COSE_WG_KDF_CONTEXT: &str = "842483F6F6F683F6F6F68219010044A101381E";
const COSE_WG_KEK: &str =
	"185E6208B1E0ABEE41FCD0890318FFE5320B5FB2D66B4976F7A51A9493E5B502";
const COSE_WG_RECIPIENT_PROTECTED: &str = "A101381E";

/// COSE_Encrypt0 from cose-wg/Examples, aes-gcm-examples/aes-gcm-enc-03.json.
const COSE_WG_ENCRYPT0: &str = "D08343A10103A1054C02D1F7E6F26C43D4868D87CE58249D64A5A59A3B04867DCCF6B8EF82F7D1A3B25EF84ECA2BC5D7593A96E943859A9CC24AD3";
const COSE_WG_ENCRYPT0_AAD: &str = "8368456E63727970743043A1010340";
const COSE_WG_ENCRYPT0_KEY: &str =
	"0F1E2D3C4B5A69788796A5B4C3D2E1F01F2E3D4C5B6A798897A6B5C4D3E2F100";

const KEY: [u8; 32] = [7; 32];

/// COSE_Sign1 from cose-wg/Examples, ecdsa-examples/ecdsa-sig-02.json.
const COSE_WG_SIGN1: &str = "D28444A1013822A104445033383454546869732069732074686520636F6E74656E742E58605F150ABD1C7D25B32065A14E05D6CB1F665D10769FF455EA9A2E0ADAB5DE63838DB257F0949C41E13330E110EBA7B912F34E1546FB1366A2568FAA91EC3E6C8D42F4A67A0EDF731D88C9AEAD52258B2E2C4740EF614F02E9D91E9B7B59622A3C";
const COSE_WG_TO_BE_SIGNED: &str = "846A5369676E61747572653144A10138224054546869732069732074686520636F6E74656E742E";
const COSE_WG_X: &str =
	"kTJyP2KSsBBhnb4kjWmMF7WHVsY55xUPgb7k64rDcjatChoZ1nvjKmYmPh5STRKc";
const COSE_WG_Y: &str =
	"mM0weMVU2DKsYDxDJkEP9hZiRZtB8fPfXbzINZj_fF7YQRynNWedHEyzAJOX2e8s";

fn crypto() -> TestCrypto {
	TestCrypto::new(&[0; 32])
}

async fn key(crypto: &TestCrypto) -> RawKeyPair {
	crypto.sign_generate(SignAlg::Es384).await.unwrap()
}

fn es384_public(key: &RawKeyPair) -> SigningKey {
	SigningKey::new(
		PublicKey::Ec2(Curve::P384, key.public.clone()),
		SignAlg::Es384,
	)
	.unwrap()
}

fn signer<'a>(kid: &'a [u8], key: &'a RawKeyPair) -> Signer<'a> {
	Signer {
		alg: SignAlg::Es384,
		kid,
		private_key: &key.private,
	}
}

/// Signs whatever headers it's given, so tests can make objects the
/// create functions would never write.
async fn signed_sign1(
	crypto: &TestCrypto,
	protected: Header,
	unprotected: Header,
	key: &RawKeyPair,
) -> Vec<u8> {
	let mut sign1 = CoseSign1Builder::new()
		.protected(protected)
		.unprotected(unprotected)
		.payload(vec![])
		.build();
	sign1.signature = crypto
		.sign(SignAlg::Es384, &key.private, &sign1.tbs_data(&[]))
		.await
		.unwrap();
	sign1.to_tagged_vec().unwrap()
}

/// A signed `COSE_Sign1` with ES384 and `typ` as its typ.
async fn sign1_with_typ(
	crypto: &TestCrypto,
	typ: &str,
	key: &RawKeyPair,
) -> Vec<u8> {
	let protected = HeaderBuilder::new()
		.algorithm(iana::Algorithm::ES384)
		.value(16, Value::Text(typ.into()))
		.build();
	signed_sign1(crypto, protected, Header::default(), key).await
}

fn cose_wg_public_key() -> SigningKey {
	let bytes = [
		vec![0x04],
		from_base64url(COSE_WG_X),
		from_base64url(COSE_WG_Y),
	]
	.concat();
	SigningKey::new(PublicKey::Ec2(Curve::P384, bytes), SignAlg::Es384).unwrap()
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

fn p384_key() -> CoseKey {
	CoseKeyBuilder::new_ec2_pub_key(
		iana::EllipticCurve::P_384,
		vec![1; 48],
		vec![2; 48],
	)
	.build()
}

/// An EC2 key with exactly these parameters, so tests can write ones
/// `to_cose_key` never would.
fn ec2_key(params: Vec<(i64, Value)>) -> CoseKey {
	CoseKey {
		kty: KeyType::Assigned(iana::KeyType::EC2),
		params: params
			.into_iter()
			.map(|(l, v)| (Label::Int(l), v))
			.collect(),
		..Default::default()
	}
}

async fn seal(
	crypto: &TestCrypto,
	plaintext: &[u8],
	external_aad: &[u8],
) -> Vec<u8> {
	encrypt0(
		crypto,
		EncryptAlg::A256Gcm,
		Typ::PrivateKeyV1,
		&KEY,
		plaintext,
		external_aad,
	)
	.await
	.unwrap()
}

/// Builds whatever COSE_Encrypt0 it's given, so tests can make objects
/// `encrypt0` would never write.
fn raw_encrypt0(
	protected: Header,
	unprotected: Header,
	ciphertext: Option<Vec<u8>>,
) -> Vec<u8> {
	let mut builder = CoseEncrypt0Builder::new()
		.protected(protected)
		.unprotected(unprotected);
	if let Some(ciphertext) = ciphertext {
		builder = builder.ciphertext(ciphertext);
	}
	builder.build().to_tagged_vec().unwrap()
}

fn a256gcm() -> Header {
	HeaderBuilder::new()
		.algorithm(iana::Algorithm::A256GCM)
		.value(16, Value::Text(Typ::PrivateKeyV1.as_str().into()))
		.build()
}

fn typ_only() -> Header {
	HeaderBuilder::new()
		.value(16, Value::Text(Typ::PrivateKeyV1.as_str().into()))
		.build()
}

/// Parsed from the example's own bytes, so the KEK is checked against what
/// it really signed into the context.
fn cose_wg_recipient_protected() -> ProtectedHeader {
	ProtectedHeader::from_cbor_bstr(Value::Bytes(from_hex(
		COSE_WG_RECIPIENT_PROTECTED,
	)))
	.unwrap()
}

const EPHEMERAL_KEY: i64 = iana::HeaderAlgorithmParameter::EphemeralKey as i64;

async fn ecdh_key(crypto: &TestCrypto) -> RawKeyPair {
	crypto.ecdh_generate(Curve::P384).await.unwrap()
}

/// `key`'s public half as a recipient key, for sealing a CEK to.
fn hpke_recipient(key: &RawKeyPair) -> RecipientKey {
	RecipientKey::new(
		PublicKey::Ec2(Curve::P384, key.public.clone()),
		KeyAgreementAlg::EcdhEsA256Kw,
	)
	.unwrap()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
	haystack.windows(needle.len()).any(|w| w == needle)
}

async fn seal_for(
	crypto: &TestCrypto,
	recipients: &[(&[u8], &RawKeyPair)],
	plaintext: &[u8],
	external_aad: &[u8],
) -> Vec<u8> {
	let curves: Vec<Curve> = recipients.iter().map(|_| Curve::P384).collect();
	seal_on(crypto, recipients, &curves, plaintext, external_aad).await
}

/// Like `seal_for`, with each recipient's key on its own curve.
async fn seal_on(
	crypto: &TestCrypto,
	recipients: &[(&[u8], &RawKeyPair)],
	curves: &[Curve],
	plaintext: &[u8],
	external_aad: &[u8],
) -> Vec<u8> {
	let keys: Vec<RecipientKey> = recipients
		.iter()
		.zip(curves)
		.map(|((_, key), curve)| {
			RecipientKey::new(
				PublicKey::Ec2(*curve, key.public.clone()),
				KeyAgreementAlg::EcdhEsA256Kw,
			)
			.unwrap()
		})
		.collect();
	let recipients: Vec<Recipient> = recipients
		.iter()
		.zip(&keys)
		.map(|((kid, _), key)| Recipient { kid, key })
		.collect();

	encrypt(
		crypto,
		EncryptAlg::A256Gcm,
		Typ::EncryptedV1,
		&recipients,
		plaintext,
		external_aad,
	)
	.await
	.unwrap()
}

async fn open(
	crypto: &TestCrypto,
	bytes: &[u8],
	kid: &[u8],
	key: &RawKeyPair,
	external_aad: &[u8],
) -> Result<Vec<u8>, CoseError> {
	decrypt(
		crypto,
		bytes,
		Typ::EncryptedV1,
		kid,
		&key.private,
		external_aad,
	)
	.await
}

/// Opens one entry with Crypto directly, building the KDF context and both
/// AADs by hand from RFC 9052 and RFC 9053. Returns the content key and the
/// plaintext.
async fn open_by_hand(
	crypto: &TestCrypto,
	bytes: &[u8],
	index: usize,
	key: &RawKeyPair,
	external_aad: &[u8],
) -> (Vec<u8>, Vec<u8>) {
	let message = CoseEncrypt::from_tagged_slice(bytes).unwrap();
	let entry = &message.recipients[index];

	let PublicKey::Ec2(curve, ephemeral) = ephemeral_of(entry);
	let secret = crypto.ecdh(curve, &key.private, &ephemeral).await.unwrap();
	let context = cbor(&Value::Array(vec![
		int(-5),
		Value::Array(vec![Value::Null; 3]),
		Value::Array(vec![Value::Null; 3]),
		Value::Array(vec![
			int(256),
			Value::Bytes(entry.protected.original_data.clone().unwrap()),
		]),
	]));
	let kek = crypto
		.hkdf(HkdfHash::Sha256, &secret, &[], &context)
		.await
		.unwrap();
	let cek = crypto
		.unwrap_key(&kek, entry.ciphertext.as_ref().unwrap())
		.await
		.unwrap();

	let aad = cbor(&Value::Array(vec![
		Value::Text("Encrypt".into()),
		Value::Bytes(message.protected.original_data.clone().unwrap()),
		Value::Bytes(external_aad.to_vec()),
	]));
	let sealed = [
		message.unprotected.iv.clone(),
		message.ciphertext.clone().unwrap(),
	]
	.concat();
	let plaintext = crypto
		.decrypt(EncryptAlg::A256Gcm, &cek, &sealed, &aad)
		.await
		.unwrap();

	(cek, plaintext)
}

fn ephemeral_of(entry: &CoseRecipient) -> PublicKey {
	let value = header_value(&entry.unprotected, EPHEMERAL_KEY).unwrap();
	ec2_from_cose_key(&CoseKey::from_cbor_value(value.clone()).unwrap()).unwrap()
}

fn with_alg(mut key: CoseKey, alg: iana::Algorithm) -> CoseKey {
	key.alg = Some(Algorithm::Assigned(alg));
	key
}

fn cbor_of<T: serde::Serialize>(value: &T) -> Vec<u8> {
	let mut bytes = Vec::new();
	ciborium::into_writer(value, &mut bytes).unwrap();
	bytes
}

fn set_ephemeral(entry: &mut CoseRecipient, value: Value) {
	entry
		.unprotected
		.rest
		.retain(|(l, _)| *l != Label::Int(EPHEMERAL_KEY));
	entry
		.unprotected
		.rest
		.push((Label::Int(EPHEMERAL_KEY), value));
}

/// So coset encodes the changed header, instead of reusing the original
/// bytes.
fn unencoded(header: Header) -> ProtectedHeader {
	ProtectedHeader {
		original_data: None,
		header,
	}
}

/// One of each message type, as the create functions write them.
async fn one_of_each(
	crypto: &TestCrypto,
) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
	let key = key(crypto).await;
	let a = ecdh_key(crypto).await;
	let sign =
		create_sign(crypto, Typ::StepV1, vec![], vec![], &[signer(b"a", &key)])
			.await
			.unwrap();
	let sign1 = create_sign1(
		crypto,
		SignAlg::Es384,
		Typ::DataV1,
		vec![],
		vec![],
		&key.private,
	)
	.await
	.unwrap();
	let encrypt = seal_for(crypto, &[(b"a", &a)], b"secret", b"").await;
	let encrypt0 = seal(crypto, b"secret", b"").await;
	(sign, sign1, encrypt, encrypt0)
}

fn untagged_sign(bytes: &[u8]) -> Vec<u8> {
	CoseSign::from_tagged_slice(bytes)
		.unwrap()
		.to_vec()
		.unwrap()
}

fn untagged_sign1(bytes: &[u8]) -> Vec<u8> {
	CoseSign1::from_tagged_slice(bytes)
		.unwrap()
		.to_vec()
		.unwrap()
}

fn untagged_encrypt(bytes: &[u8]) -> Vec<u8> {
	CoseEncrypt::from_tagged_slice(bytes)
		.unwrap()
		.to_vec()
		.unwrap()
}

fn untagged_encrypt0(bytes: &[u8]) -> Vec<u8> {
	CoseEncrypt0::from_tagged_slice(bytes)
		.unwrap()
		.to_vec()
		.unwrap()
}
