use ciborium::value::Value;
use coset::{
	CoseSign, CoseSignBuilder, CoseSignatureBuilder, Header, HeaderBuilder,
	TaggedCborSerializable,
};
use serde::Serialize;

use super::chain::*;
use super::passkey::*;
use super::records::*;
use super::resources::Error;
use super::step::*;
use super::unlocked::Unlocked;
use crate::algorithms::{
	Alg, Curve, EncryptAlg, HPKE_1_KE, KeyAgreementAlg, SignAlg,
};
use crate::cose::encryption::{Recipient, decrypt0, encrypt};
use crate::cose::keys::{
	Key, KeyPair, PublicKey, RecipientKey, SigningKey, generate_recipient_key,
	generate_signing_key,
};
use crate::cose::resources::Typ;
use crate::cose::signing::{
	parse_sign, parse_sign1, verify_sign_signature, verify_sign1,
};
use crate::deps::crypto::Crypto;
use crate::deps::test_crypto::TestCrypto;
use crate::hash::Hash;
use crate::resources::CoreError;

/// =======================================================================
/// Since we have a bunch of test helpers that are shared in this module,
/// we keep all tests in this single file rather than keeping them
/// in the implementation files.
/// =======================================================================

mod create_chain {
	use super::*;

	/// The step would be rejected by every reader, so it isn't built.
	#[test]
	fn refuses_a_signer_that_isnt_the_passkeys_chain_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let stranger = member(&crypto, 9).await;

			let result = create_chain(
				&crypto,
				a.entry(),
				stranger.posing_as(a.id()).chain_signer(),
			)
			.await;

			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn starts_with_one_step() {
		pollster::block_on(async {
			let (chain, _, _) = one_passkey_chain(&crypto()).await;
			assert_eq!(chain.steps.len(), 1);
		});
	}

	#[test]
	fn first_step_has_no_prev() {
		pollster::block_on(async {
			let (chain, _, _) = one_passkey_chain(&crypto()).await;
			assert_eq!(chain.steps[0].body.prev, None);
		});
	}

	#[test]
	fn first_step_lists_the_passkey() {
		pollster::block_on(async {
			let (chain, _, _) = one_passkey_chain(&crypto()).await;
			assert_eq!(credential_ids(&chain.steps[0]), vec![vec![1; 16]]);
		});
	}

	#[test]
	fn returns_the_step_it_stored() {
		pollster::block_on(async {
			let (chain, packed, _) = one_passkey_chain(&crypto()).await;
			assert_eq!(chain.steps[0].packed.bytes, packed.bytes);
		});
	}

	#[test]
	fn is_signed_by_the_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, _, keys) = one_passkey_chain(&crypto).await;
			let step = &chain.steps[0];
			assert_eq!(signer_ids(step), vec![vec![1; 16]]);
			assert!(verifies(&crypto, &keys, step, 0).await);
		});
	}

	#[test]
	fn signature_covers_the_body() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, _, keys) = one_passkey_chain(&crypto).await;
			let mut sign = chain.steps[0].sign.clone();
			sign.payload.as_mut().unwrap()[0] ^= 1;

			let result = verify_sign_signature(
				&crypto,
				&sign,
				&sign.signatures[0],
				&keys.public,
			)
			.await;

			assert!(result.is_err());
		});
	}

	#[test]
	fn is_a_tagged_cose_sign_with_exactly_the_step_typ() {
		pollster::block_on(async {
			let (_, packed, _) = one_passkey_chain(&crypto()).await;

			let Value::Tag(98, content) = cbor_value(&packed.bytes) else {
				panic!("expected the COSE_Sign tag");
			};
			let Value::Array(parts) = *content else {
				panic!("expected an array");
			};
			assert_eq!(parts.len(), 4);
			let sign = CoseSign::from_tagged_slice(&packed.bytes).unwrap();
			assert_eq!(sign.protected.header, step_protected());
			assert!(sign.unprotected.is_empty());
		});
	}

	/// Each signature names its signer and alg, both signed.
	#[test]
	fn each_signature_protects_exactly_its_alg_and_kid() {
		pollster::block_on(async {
			let (chain, _, keys) = one_passkey_chain(&crypto()).await;

			let signature = &chain.steps[0].sign.signatures[0];

			let expected = HeaderBuilder::new()
				.algorithm(keys.public.alg().to_iana())
				.key_id(vec![1; 16])
				.build();
			assert_eq!(signature.protected.header, expected);
			assert!(signature.unprotected.is_empty());
		});
	}

	#[test]
	fn the_body_is_exactly_prev_and_passkey_records() {
		pollster::block_on(async {
			let (chain, packed, _) = one_passkey_chain(&crypto()).await;

			let sign = CoseSign::from_tagged_slice(&packed.bytes).unwrap();
			let body = cbor_value(sign.payload.as_deref().unwrap());

			let Value::Map(fields) = body else {
				panic!("the body isn't a map");
			};
			let names: Vec<_> = fields.iter().map(|(k, _)| k.clone()).collect();
			assert_eq!(
				names,
				vec![
					Value::Text("prev".into()),
					Value::Text("passkey_records".into())
				]
			);
			assert_eq!(chain.steps[0].body.prev, None);
		});
	}

	/// The step lists the passkey by its record's hash, and the chain holds
	/// that record.
	#[test]
	fn lists_the_passkey_by_its_records_hash() {
		pollster::block_on(async {
			let (chain, packed, _) = one_passkey_chain(&crypto()).await;
			let record = chain.passkey_records().iter().next().unwrap();

			let sign = CoseSign::from_tagged_slice(&packed.bytes).unwrap();
			let body: StepBody =
				ciborium::from_reader(sign.payload.as_deref().unwrap()).unwrap();

			assert_eq!(body.passkey_records, vec![record.hash().clone()]);
			assert!(body.passkey_records[0].matches(&record.to_bytes()));
		});
	}

	/// Passkey keys go into the record as `COSE_Key`s, with the alg each is
	/// for.
	#[test]
	fn lists_the_passkeys_keys_as_cose_keys_with_their_alg() {
		pollster::block_on(async {
			let (chain, _, _) = one_passkey_chain(&crypto()).await;
			let record = chain.passkey_records().iter().next().unwrap();

			let entry = cbor_value(&record.to_bytes());

			for (name, alg) in [
				("chain_signing_key", SignAlg::CURRENT.to_iana() as i64),
				("recipient_key", HPKE_1_KE),
			] {
				let key = field(&entry, name);
				assert_eq!(field_int(key, 3), Some(alg), "{name}");
			}
		});
	}
}

mod create_next_step_adding_passkey {
	use super::*;

	#[test]
	fn links_to_the_last_step() {
		pollster::block_on(async {
			let (chain, step, _, _) = adding_step(&crypto()).await;
			assert_eq!(step.body.prev, Some(chain.steps[0].hash));
		});
	}

	#[test]
	fn lists_old_and_new_passkeys() {
		pollster::block_on(async {
			let (_, step, _, _) = adding_step(&crypto()).await;
			assert_eq!(credential_ids(&step), vec![vec![1; 16], vec![2; 16]]);
		});
	}

	#[test]
	fn is_signed_by_both_passkeys() {
		pollster::block_on(async {
			let crypto = crypto();
			let (_, step, first_keys, second_keys) = adding_step(&crypto).await;
			assert_eq!(signer_ids(&step), vec![vec![1; 16], vec![2; 16]]);
			assert!(verifies(&crypto, &first_keys, &step, 0).await);
			assert!(verifies(&crypto, &second_keys, &step, 1).await);
		});
	}

	#[test]
	fn fails_on_an_empty_chain() {
		pollster::block_on(async {
			let crypto = crypto();
			let (_, first_keys) = passkey_with_keys(&crypto, 1).await;
			let (second, second_keys) = passkey_with_keys(&crypto, 2).await;
			let empty = Chain {
				steps: vec![],
				..Default::default()
			};

			let result = create_next_step_adding_passkey(
				&crypto,
				&empty,
				second,
				signer(1, &first_keys),
				signer(2, &second_keys),
			)
			.await;

			assert_eq!(code(result), "internal");
		});
	}
}

mod create_next_step_removing_passkey {
	use super::*;

	#[test]
	fn links_to_the_last_step() {
		pollster::block_on(async {
			let (chain, step, _) = removing_step(&crypto()).await;
			assert_eq!(step.body.prev, Some(chain.steps[1].hash));
		});
	}

	#[test]
	fn drops_the_passkey() {
		pollster::block_on(async {
			let (_, step, _) = removing_step(&crypto()).await;
			assert_eq!(credential_ids(&step), vec![vec![1; 16]]);
		});
	}

	#[test]
	fn is_signed_by_the_remover() {
		pollster::block_on(async {
			let crypto = crypto();
			let (_, step, first_keys) = removing_step(&crypto).await;
			assert_eq!(signer_ids(&step), vec![vec![1; 16]]);
			assert!(verifies(&crypto, &first_keys, &step, 0).await);
		});
	}

	#[test]
	fn fails_for_an_unknown_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, first_keys) = two_passkey_chain(&crypto).await;

			let result = create_next_step_removing_passkey(
				&crypto,
				&chain,
				&[9; 16],
				signer(1, &first_keys),
			)
			.await;

			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn fails_for_the_last_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, _, first_keys) = one_passkey_chain(&crypto).await;

			let result = create_next_step_removing_passkey(
				&crypto,
				&chain,
				&[1; 16],
				signer(1, &first_keys),
			)
			.await;

			assert_eq!(code(result), "invalid_input");
		});
	}
}

mod parsed_step_parse {
	use super::*;

	#[test]
	fn unpacks_the_body() {
		let parsed = ParsedStep::parse(packed_sample(), &sample_records()).unwrap();
		assert_eq!(parsed.body.prev, Some(sample_prev()));
		assert_eq!(credential_ids(&parsed), vec![vec![1; 16], vec![2; 16]]);
		assert_eq!(parsed.passkeys().nth(1), Some(&passkey(2)));
		assert_eq!(
			parsed.body.passkey_records[1],
			PasskeyRecord::new(passkey(2)).unwrap().hash().clone()
		);
	}

	/// The hash covers the protected header (so the typ) and the body, built
	/// by hand here so the tests pin it.
	#[test]
	fn hashes_the_protected_header_and_the_body() {
		let packed = packed_sample();
		let sign = CoseSign::from_tagged_slice(&packed.bytes).unwrap();
		let expected = Hash::sha512(&pack(&Value::Array(vec![
			Value::Bytes(sign.protected.original_data.unwrap()),
			Value::Bytes(sign.payload.unwrap()),
		])));

		let parsed = ParsedStep::parse(packed, &sample_records()).unwrap();

		assert_eq!(parsed.hash, expected);
	}

	/// Signatures can be changed without the key, so they're left out.
	#[test]
	fn the_hash_doesnt_cover_the_signatures() {
		let honest = packed_sample();
		let mut sign = CoseSign::from_tagged_slice(&honest.bytes).unwrap();
		sign.signatures[0].signature[0] ^= 1;
		sign.signatures.pop();
		let changed = PackedStep {
			bytes: sign.to_tagged_vec().unwrap(),
		};

		let honest = ParsedStep::parse(honest, &sample_records()).unwrap();
		let changed = ParsedStep::parse(changed, &sample_records()).unwrap();

		assert_eq!(changed.hash, honest.hash);
		assert!(changed.is_named_by(&honest.hash));
	}

	#[test]
	fn is_named_by_its_hash_with_either_algorithm() {
		let packed = packed_sample();
		let input = hash_input(&packed);

		let parsed = ParsedStep::parse(packed, &sample_records()).unwrap();

		assert!(parsed.is_named_by(&Hash::sha512(&input)));
		assert!(parsed.is_named_by(&Hash::sha384(&input)));
		assert!(!parsed.is_named_by(&Hash::sha512(b"elsewhere")));
		assert!(!parsed.is_named_by(&Hash::sha512(&parsed.packed.bytes)));
	}

	#[test]
	fn keeps_the_packed_step() {
		let packed = packed_sample();
		let bytes = packed.bytes.clone();

		let parsed = ParsedStep::parse(packed, &sample_records()).unwrap();

		assert_eq!(parsed.packed.bytes, bytes);
		assert_eq!(signer_ids(&parsed), vec![vec![1; 16], vec![2; 16]]);
	}

	#[test]
	fn rejects_garbage() {
		for bytes in [b"nope".to_vec(), vec![], pack(&Value::Map(vec![]))] {
			let garbage = PackedStep { bytes };
			assert_eq!(
				code(ParsedStep::parse(garbage, &sample_records())),
				"invalid_step"
			);
		}
	}

	#[test]
	fn rejects_a_body_that_isnt_a_step_body() {
		let step = fake_signed(b"not a step body".to_vec(), &[1]);

		assert_eq!(
			code(ParsedStep::parse(step, &sample_records())),
			"invalid_step"
		);
	}

	/// Steps come from the backend, so a body with anything extra is refused.
	#[test]
	fn rejects_a_body_with_unknown_fields() {
		let body = pack(&StepBodyWith {
			version: 1,
			prev: Some(sample_prev()),
			passkey_records: step_body().passkey_records,
		});
		let step = fake_signed(body, &[1]);

		assert_eq!(
			code(ParsedStep::parse(step, &sample_records())),
			"invalid_step"
		);
	}

	#[test]
	fn rejects_a_step_without_a_payload() {
		let mut sign = CoseSign::from_tagged_slice(&packed_sample().bytes).unwrap();
		sign.payload = None;
		let step = PackedStep {
			bytes: sign.to_tagged_vec().unwrap(),
		};

		assert_eq!(
			code(ParsedStep::parse(step, &sample_records())),
			"invalid_step"
		);
	}

	/// Moved with the passkey into its record: a record whose chain signing
	/// key has no alg can't be read.
	#[test]
	fn rejects_a_passkey_key_without_its_alg() {
		let mut record =
			cbor_value(&PasskeyRecord::new(passkey(1)).unwrap().to_bytes());
		let Value::Map(fields) = &mut record else {
			unreachable!()
		};
		let (_, Value::Map(key)) = fields
			.iter_mut()
			.find(|(k, _)| *k == Value::Text("chain_signing_key".into()))
			.unwrap()
		else {
			unreachable!()
		};
		key.retain(|(label, _)| *label != Value::from(3));

		assert_eq!(
			code(PasskeyRecord::from_bytes(&pack(&record))),
			"invalid_step"
		);
	}
}

mod packed_step_from_bytes {
	use super::*;

	#[test]
	fn keeps_the_bytes() {
		let sample = packed_sample();
		let packed = PackedStep::from_bytes(&sample.bytes).unwrap();
		assert_eq!(packed.bytes, sample.bytes);
	}

	#[test]
	fn rejects_garbage() {
		assert_eq!(code(PackedStep::from_bytes(b"nope")), "invalid_step");
	}

	#[test]
	fn rejects_another_kind_of_cose_object() {
		pollster::block_on(async {
			let crypto = crypto();
			let c = member(&crypto, 3).await;
			let permit = c.chain_signer().sign_permit(&crypto, vec![]).await.unwrap();

			assert_eq!(code(PackedStep::from_bytes(&permit)), "invalid_step");
		});
	}

	#[test]
	fn rejects_a_cose_sign_with_another_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let typ = Typ::StepV1.as_str();
			for (name, typ, expected) in [
				(
					"v=2",
					Value::Text(typ.replace("v=1", "v=2")),
					"unsupported_version",
				),
				(
					"no version",
					Value::Text(typ.replace("; v=1", "")),
					"invalid_step",
				),
				(
					"permit typ",
					Value::Text(Typ::PermitV1.as_str().into()),
					"invalid_step",
				),
				("not text", Value::from(1), "invalid_step"),
			] {
				let step = step_with_typ(&crypto, Some(typ), None, &[&a], &[&a]).await;

				assert_eq!(
					code(PackedStep::from_bytes(&step.bytes)),
					expected,
					"{name}"
				);
			}
		});
	}
}

mod packed_step_to_bytes {
	use super::*;

	#[test]
	fn is_the_cose_sign_bytes() {
		let sample = packed_sample();
		assert_eq!(sample.to_bytes().unwrap(), sample.bytes);
	}

	#[test]
	fn round_trips_through_from_bytes() {
		let sample = packed_sample();
		let packed = PackedStep::from_bytes(&sample.to_bytes().unwrap()).unwrap();
		assert_eq!(packed.bytes, sample.bytes);
	}

	/// The wrappers store steps through serde, so that has to be the bytes
	/// too.
	#[test]
	fn serializes_as_a_cbor_byte_string() {
		let sample = packed_sample();
		assert_eq!(cbor_value(&pack(&sample)), Value::Bytes(sample.bytes));
	}
}

mod chain_append {
	use super::*;

	#[test]
	fn accepts_a_step_adding_a_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let (step, record) = create_next_step_adding_passkey(
				&crypto,
				&chain,
				b.entry(),
				a.chain_signer(),
				b.chain_signer(),
			)
			.await
			.unwrap();

			chain
				.append(&crypto, step, PasskeyRecords::from(vec![record]))
				.await
				.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), b.id()]);
		});
	}

	#[test]
	fn accepts_a_step_removing_a_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;
			let s2 = raw_step(&crypto, Some(hash(&s1)), &[&a, &b], &[&a, &b]).await;
			let mut chain = chain_from(vec![s1, s2], records(&[&a, &b]));
			let step = create_next_step_removing_passkey(
				&crypto,
				&chain,
				&b.id(),
				a.chain_signer(),
			)
			.await
			.unwrap();

			chain
				.append(&crypto, step, PasskeyRecords::default())
				.await
				.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id()]);
		});
	}

	#[test]
	fn accepts_a_step_linking_with_sha384() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;
			let mut chain = chain_from(vec![s1.clone()], records(&[&a]));
			let s2 = raw_step(
				&crypto,
				Some(Hash::sha384(&hash_input(&s1))),
				&[&a, &b],
				&[&a, &b],
			)
			.await;

			chain.append(&crypto, s2, records(&[&b])).await.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), b.id()]);
		});
	}

	#[test]
	fn rejects_a_sha384_prev_of_another_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let step = raw_step(
				&crypto,
				Some(Hash::sha384(b"elsewhere")),
				&[&a, &b],
				&[&a, &b],
			)
			.await;

			assert_eq!(
				code(chain.append(&crypto, step, records(&[&b])).await),
				"invalid_step"
			);
		});
	}

	#[test]
	fn rejects_a_prev_with_an_unsupported_hash_algorithm() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let sha256 = Value::Array(vec![
				Value::Integer((-16).into()),
				Value::Bytes(vec![0; 32]),
			]);
			let body = pack(&RawPrevStepBody {
				prev: sha256,
				passkey_records: hashes(&[&a, &b]),
			});
			let step = signed_body(&crypto, body, &[&a, &b]).await;

			assert_eq!(
				code(chain.append(&crypto, step, records(&[&b])).await),
				"invalid_step"
			);
		});
	}

	#[test]
	fn rejects_a_step_that_doesnt_link_to_the_last_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let step = raw_step(
				&crypto,
				Some(Hash::sha512(b"elsewhere")),
				&[&a, &b],
				&[&a, &b],
			)
			.await;

			assert_eq!(
				code(chain.append(&crypto, step, records(&[&b])).await),
				"invalid_step"
			);
		});
	}

	#[test]
	fn rejects_a_step_without_prev() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let step = raw_step(&crypto, None, &[&a, &b], &[&a, &b]).await;

			assert_eq!(
				code(chain.append(&crypto, step, records(&[&b])).await),
				"invalid_step"
			);
		});
	}

	#[test]
	fn rejects_a_step_signed_only_by_an_unknown_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let stranger = member(&crypto, 9).await;
			let prev = last_hash(&chain);
			let step = raw_step(&crypto, prev, &[&a, &stranger], &[&stranger]).await;

			assert_eq!(
				code(chain.append(&crypto, step, records(&[&stranger])).await),
				"invalid_step"
			);
		});
	}

	#[test]
	fn rejects_an_adding_step_the_new_passkey_didnt_sign() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let prev = last_hash(&chain);
			let step = raw_step(&crypto, prev, &[&a, &b], &[&a]).await;

			assert_eq!(
				code(chain.append(&crypto, step, records(&[&b])).await),
				"invalid_step"
			);
		});
	}

	#[test]
	fn rejects_a_step_with_a_tampered_body() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let stranger = member(&crypto, 9).await;
			let prev = last_hash(&chain);
			let honest = raw_step(&crypto, prev, &[&a, &b], &[&a, &b]).await;
			let mut sign = CoseSign::from_tagged_slice(&honest.bytes).unwrap();
			sign.payload = Some(pack(&StepBody {
				prev,
				passkey_records: hashes(&[&a, &b, &stranger]),
			}));
			let step = PackedStep {
				bytes: sign.to_tagged_vec().unwrap(),
			};

			assert_eq!(
				code(chain.append(&crypto, step, records(&[&b, &stranger])).await),
				"invalid_step"
			);
		});
	}

	/// The typ is in the signed protected header, so it can't be changed
	/// either.
	#[test]
	fn rejects_a_step_with_a_tampered_protected_header() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let prev = last_hash(&chain);
			let honest = raw_step(&crypto, prev, &[&a, &b], &[&a, &b]).await;
			let mut sign = CoseSign::from_tagged_slice(&honest.bytes).unwrap();
			let mut header = step_protected();
			header
				.rest
				.push((coset::Label::Int(-65537), Value::from(1)));
			sign.protected = coset::ProtectedHeader {
				original_data: None,
				header,
			};
			let step = PackedStep {
				bytes: sign.to_tagged_vec().unwrap(),
			};

			assert_eq!(
				code(chain.append(&crypto, step, records(&[&b])).await),
				"invalid_step"
			);
		});
	}

	/// The kid is signed, so A's signature can't be passed off as B's.
	#[test]
	fn rejects_a_signature_moved_to_another_signer() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let c = member(&crypto, 3).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;
			let s2 = raw_step(&crypto, Some(hash(&s1)), &[&a, &b], &[&a, &b]).await;
			let mut chain = chain_from(vec![s1, s2], records(&[&a, &b]));
			let honest =
				raw_step(&crypto, last_hash(&chain), &[&a, &b, &c], &[&a, &c]).await;
			let mut sign = CoseSign::from_tagged_slice(&honest.bytes).unwrap();
			let mut header = sign.signatures[0].protected.header.clone();
			header.key_id = b.id();
			sign.signatures[0].protected = coset::ProtectedHeader {
				original_data: None,
				header,
			};
			let step = PackedStep {
				bytes: sign.to_tagged_vec().unwrap(),
			};

			assert_eq!(
				code(chain.append(&crypto, step, records(&[&c])).await),
				"invalid_step"
			);
		});
	}

	#[test]
	fn rejects_a_kid_only_in_the_unprotected_header() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let honest =
				raw_step(&crypto, last_hash(&chain), &[&a, &b], &[&a, &b]).await;
			let mut sign = CoseSign::from_tagged_slice(&honest.bytes).unwrap();
			for signature in &mut sign.signatures {
				let mut header = signature.protected.header.clone();
				signature.unprotected.key_id = std::mem::take(&mut header.key_id);
				signature.protected = coset::ProtectedHeader {
					original_data: None,
					header,
				};
			}
			let step = PackedStep {
				bytes: sign.to_tagged_vec().unwrap(),
			};

			assert_eq!(
				code(chain.append(&crypto, step, records(&[&b])).await),
				"invalid_step"
			);
		});
	}

	#[test]
	fn rejects_a_signature_made_with_the_wrong_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let stranger = member(&crypto, 9).await;
			let posing_as_a = ChainSigner::new(
				a.id(),
				SignAlg::CURRENT,
				stranger.keys.private.clone(),
			);
			let body = StepBody {
				prev: last_hash(&chain),
				passkey_records: hashes(&[&a, &stranger]),
			};
			let step =
				build_step(&crypto, &body, &[posing_as_a, stranger.chain_signer()])
					.await
					.unwrap();

			assert_eq!(
				code(chain.append(&crypto, step, records(&[&stranger])).await),
				"invalid_step"
			);
		});
	}

	#[test]
	fn rejects_a_step_with_no_passkeys() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let step = raw_step(&crypto, last_hash(&chain), &[], &[&a]).await;

			assert_eq!(
				code(chain.append(&crypto, step, PasskeyRecords::default()).await),
				"invalid_step"
			);
		});
	}

	#[test]
	fn rejects_a_step_listing_a_passkey_twice() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let step = raw_step(&crypto, last_hash(&chain), &[&a, &a], &[&a]).await;

			assert_eq!(
				code(chain.append(&crypto, step, PasskeyRecords::default()).await),
				"invalid_step"
			);
		});
	}

	#[test]
	fn rejects_a_step_signed_by_a_removed_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;
			let s2 = raw_step(&crypto, Some(hash(&s1)), &[&a, &b], &[&a, &b]).await;
			let s3 = raw_step(&crypto, Some(hash(&s2)), &[&a], &[&a]).await;
			let mut chain = chain_from(vec![s1, s2, s3], records(&[&a, &b]));
			let prev = last_hash(&chain);
			let step = raw_step(&crypto, prev, &[&a, &b], &[&b]).await;

			assert_eq!(
				code(chain.append(&crypto, step, PasskeyRecords::default()).await),
				"invalid_step"
			);
		});
	}

	#[test]
	fn rejects_a_step_changing_an_existing_passkeys_keys() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let stranger = member(&crypto, 9).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;
			let s2 = raw_step(&crypto, Some(hash(&s1)), &[&a, &b], &[&a, &b]).await;
			let mut chain = chain_from(vec![s1, s2], records(&[&a, &b]));
			let replaced_b = stranger.posing_as(b.id());
			let prev = last_hash(&chain);
			let step = raw_step(&crypto, prev, &[&a, &replaced_b], &[&a]).await;

			assert_eq!(
				code(chain.append(&crypto, step, records(&[&replaced_b])).await),
				"invalid_step"
			);
		});
	}

	#[test]
	fn rejects_a_step_changing_an_existing_passkeys_keys_even_if_the_new_key_signs()
	 {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let stranger = member(&crypto, 9).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;
			let s2 = raw_step(&crypto, Some(hash(&s1)), &[&a, &b], &[&a, &b]).await;
			let mut chain = chain_from(vec![s1, s2], records(&[&a, &b]));
			let replaced_b = stranger.posing_as(b.id());
			let prev = last_hash(&chain);
			let step =
				raw_step(&crypto, prev, &[&a, &replaced_b], &[&a, &replaced_b]).await;

			assert_eq!(
				code(chain.append(&crypto, step, records(&[&replaced_b])).await),
				"invalid_step"
			);
		});
	}

	#[test]
	fn leaves_the_chain_unchanged_when_rejecting() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let stranger = member(&crypto, 9).await;
			let before = last_hash(&chain);
			let step =
				raw_step(&crypto, before, &[&a, &stranger], &[&stranger]).await;

			let _ = chain.append(&crypto, step, records(&[&stranger])).await;

			assert_eq!(chain.steps.len(), 1);
			assert_eq!(last_hash(&chain), before);
		});
	}
}

mod load_chain {
	use super::*;

	/// Every passkey is new in a first step, so one that didn't sign would
	/// be trusted without proving it holds its chain signing key.
	#[test]
	fn rejects_a_first_step_not_signed_by_every_passkey_it_lists() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let s1 = raw_step(&crypto, None, &[&a, &b], &[&a]).await;

			let result = load_chain(
				&crypto,
				vec![s1],
				records(&[&a, &b]),
				&a.id(),
				&a.keys.public,
				None,
			)
			.await;

			assert_eq!(code(result), "invalid_step");
		});
	}

	#[test]
	fn accepts_a_first_step_signed_by_every_passkey_it_lists() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let s1 = raw_step(&crypto, None, &[&a, &b], &[&a, &b]).await;

			let chain = load_chain(
				&crypto,
				vec![s1],
				records(&[&a, &b]),
				&a.id(),
				&a.keys.public,
				None,
			)
			.await
			.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), b.id()]);
		});
	}

	#[test]
	fn rejects_a_first_step_signed_by_a_passkey_it_doesnt_list() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let stranger = member(&crypto, 9).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a, &stranger]).await;

			let result = load_chain(
				&crypto,
				vec![s1],
				records(&[&a, &stranger]),
				&a.id(),
				&a.keys.public,
				None,
			)
			.await;

			assert_eq!(code(result), "invalid_step");
		});
	}

	#[test]
	fn starts_at_the_step_my_passkey_signed_when_joining() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, records, _, _, c) = proposal_example(&crypto).await;

			let chain = load_chain(
				&crypto,
				steps,
				records.clone(),
				&c.id(),
				&c.keys.public,
				None,
			)
			.await
			.unwrap();

			assert!(!chain.steps.is_empty());
		});
	}

	#[test]
	fn trusts_the_passkeys_in_the_last_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, records, a, _, c) = proposal_example(&crypto).await;

			let chain = load_chain(
				&crypto,
				steps,
				records.clone(),
				&c.id(),
				&c.keys.public,
				None,
			)
			.await
			.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
		});
	}

	#[test]
	fn fails_if_my_passkey_never_signed_a_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let c = member(&crypto, 3).await;
			let stranger = member(&crypto, 9).await;
			let s1 = raw_step(&crypto, None, &[&stranger], &[&stranger]).await;
			let s2 =
				raw_step(&crypto, Some(hash(&s1)), &[&stranger, &c], &[&stranger])
					.await;

			let result = load_chain(
				&crypto,
				vec![s1, s2],
				records(&[&c, &stranger]),
				&c.id(),
				&c.keys.public,
				None,
			)
			.await;

			assert_eq!(code(result), "invalid_step");
		});
	}

	#[test]
	fn ignores_a_step_with_my_id_but_another_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let c = member(&crypto, 3).await;
			let stranger = member(&crypto, 9).await;
			let fake_c = stranger.posing_as(c.id());
			let s1 = raw_step(&crypto, None, &[&fake_c], &[&fake_c]).await;

			let result = load_chain(
				&crypto,
				vec![s1],
				records(&[&fake_c]),
				&c.id(),
				&c.keys.public,
				None,
			)
			.await;

			assert_eq!(code(result), "invalid_step");
		});
	}

	#[test]
	fn rejects_a_removed_passkey_skipping_its_removal() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, mut records, a, b, c) = proposal_example(&crypto).await;
			let stranger = member(&crypto, 9).await;
			let prev = Some(hash(&steps[3]));
			let forged =
				raw_step(&crypto, prev, &[&a, &b, &c, &stranger], &[&b, &stranger])
					.await;
			steps.push(forged);
			records.push(stranger.record());

			let chain = load_chain(
				&crypto,
				steps,
				records.clone(),
				&c.id(),
				&c.keys.public,
				None,
			)
			.await
			.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
		});
	}

	#[test]
	fn stops_at_a_step_that_doesnt_link_to_the_one_before() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, records, a, b, c) = proposal_example(&crypto).await;
			steps.truncate(3);
			let prev = Some(hash(&steps[1]));
			let skipping = raw_step(&crypto, prev, &[&a, &c], &[&c]).await;
			steps.push(skipping);

			let chain = load_chain(
				&crypto,
				steps,
				records.clone(),
				&c.id(),
				&c.keys.public,
				None,
			)
			.await
			.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), b.id(), c.id()]);
		});
	}

	#[test]
	fn accepts_a_chain_that_extends_the_step_i_verified_before() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, records, a, _, c) = proposal_example(&crypto).await;
			let remembered = Some(hash(&steps[2]));

			let chain = load_chain(
				&crypto,
				steps,
				records.clone(),
				&c.id(),
				&c.keys.public,
				remembered,
			)
			.await
			.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
		});
	}

	#[test]
	fn accepts_a_chain_ending_at_the_step_i_verified_before() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, records, a, _, c) = proposal_example(&crypto).await;
			let remembered = Some(hash(&steps[3]));

			let chain = load_chain(
				&crypto,
				steps,
				records.clone(),
				&c.id(),
				&c.keys.public,
				remembered,
			)
			.await
			.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
		});
	}

	#[test]
	fn rejects_a_chain_missing_the_step_i_verified_before() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, records, _, _, c) = proposal_example(&crypto).await;
			let remembered = Some(hash(&steps[3]));
			steps.truncate(3);

			let result = load_chain(
				&crypto,
				steps,
				records.clone(),
				&c.id(),
				&c.keys.public,
				remembered,
			)
			.await;

			assert_eq!(code(result), "rollback_detected");
		});
	}

	#[test]
	fn accepts_a_remembered_sha384_hash() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, records, a, _, c) = proposal_example(&crypto).await;
			let remembered = Some(Hash::sha384(&hash_input(&steps[2])));

			let chain = load_chain(
				&crypto,
				steps,
				records.clone(),
				&c.id(),
				&c.keys.public,
				remembered,
			)
			.await
			.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
		});
	}

	#[test]
	fn rejects_a_passkey_that_was_removed() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, records, _, b, _) = proposal_example(&crypto).await;

			let result = load_chain(
				&crypto,
				steps,
				records.clone(),
				&b.id(),
				&b.keys.public,
				None,
			)
			.await;

			assert_eq!(code(result), "passkey_not_trusted");
		});
	}
}

mod reload_chain {
	use super::*;

	#[test]
	fn reloads_the_same_chain_as_load() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, records, a, _, c) = proposal_example(&crypto).await;
			let loaded = load_chain(
				&crypto,
				steps.clone(),
				records.clone(),
				&c.id(),
				&c.keys.public,
				None,
			)
			.await
			.unwrap();
			let remembered = last_hash(&loaded).unwrap();

			let reloaded =
				reload_chain(&crypto, steps, records.clone(), &c.id(), remembered)
					.await
					.unwrap();

			assert_eq!(last_hash(&reloaded), last_hash(&loaded));
			assert_eq!(trusted_ids(&reloaded), vec![a.id(), c.id()]);
			assert_eq!(reloaded.rejected_steps(), 0);
		});
	}

	#[test]
	fn accepts_valid_steps_after_the_remembered_one() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, records, a, _, c) = proposal_example(&crypto).await;
			let step_2 = hash(&steps[1]);

			let chain =
				reload_chain(&crypto, steps, records.clone(), &c.id(), step_2)
					.await
					.unwrap();

			assert_eq!(chain.steps.len(), 4);
			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
			assert_eq!(chain.rejected_steps(), 0);
		});
	}

	#[test]
	fn accepts_a_remembered_sha384_hash() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, records, a, _, c) = proposal_example(&crypto).await;
			let step_2 = Hash::sha384(&hash_input(&steps[1]));

			let chain =
				reload_chain(&crypto, steps, records.clone(), &c.id(), step_2)
					.await
					.unwrap();

			assert_eq!(chain.steps.len(), 4);
			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
		});
	}

	#[test]
	fn fails_if_the_remembered_step_is_missing() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, records, _, _, c) = proposal_example(&crypto).await;
			let step_4 = hash(&steps[3]);

			let result = reload_chain(
				&crypto,
				steps[..3].to_vec(),
				records.clone(),
				&c.id(),
				step_4,
			)
			.await;

			assert_eq!(code(result), "rollback_detected");
		});
	}

	#[test]
	fn rejects_a_forged_step_after_the_remembered_one() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, mut records, a, _, c) = proposal_example(&crypto).await;
			let step_4 = hash(&steps[3]);
			let stranger = member(&crypto, 9).await;
			steps.push(
				raw_step(&crypto, Some(step_4), &[&a, &c, &stranger], &[&stranger])
					.await,
			);
			records.push(stranger.record());

			let chain =
				reload_chain(&crypto, steps, records.clone(), &c.id(), step_4)
					.await
					.unwrap();

			assert_eq!(chain.rejected_steps(), 1);
			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
			assert_eq!(code(chain.check_writable()), "steps_rejected");
		});
	}

	#[test]
	fn fails_if_my_passkey_was_removed_after_the_remembered_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, records, _, b, _) = proposal_example(&crypto).await;
			let step_3 = hash(&steps[2]);

			let result =
				reload_chain(&crypto, steps, records.clone(), &b.id(), step_3).await;

			assert_eq!(code(result), "passkey_not_trusted");
		});
	}
}

mod mixed_hash_algorithms {
	use super::*;

	#[test]
	fn loads_a_chain_whose_links_switch_algorithms() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, members) = mixed_chain(&crypto, &alternating()).await;
			let a = &members[0];
			let records = all_records(&members);

			let chain = load_chain(
				&crypto,
				steps,
				records.clone(),
				&a.id(),
				&a.keys.public,
				None,
			)
			.await
			.unwrap();

			assert_eq!(chain.steps.len(), 5);
			assert_eq!(chain.rejected_steps(), 0);
			assert_eq!(trusted_ids(&chain), member_ids(&members));
		});
	}

	#[test]
	fn writes_on_top_of_a_sha384_link_and_still_verifies() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, members) = mixed_chain(&crypto, &alternating()).await;
			let a = &members[0];
			let records = all_records(&members);
			let mut chain = load_chain(
				&crypto,
				steps,
				records.clone(),
				&a.id(),
				&a.keys.public,
				None,
			)
			.await
			.unwrap();
			let new = member(&crypto, 9).await;

			let (step, record) = create_next_step_adding_passkey(
				&crypto,
				&chain,
				new.entry(),
				a.chain_signer(),
				new.chain_signer(),
			)
			.await
			.unwrap();
			chain
				.append(&crypto, step, PasskeyRecords::from(vec![record]))
				.await
				.unwrap();

			let loaded = load_chain(
				&crypto,
				chain.packed_steps(),
				chain.passkey_records().clone(),
				&a.id(),
				&a.keys.public,
				None,
			)
			.await
			.unwrap();

			assert_eq!(loaded.steps.len(), 6);
			assert_eq!(loaded.rejected_steps(), 0);
			assert_eq!(
				loaded.steps[5].body.prev,
				Some(Hash::new(&hash_input(&loaded.steps[4].packed)))
			);
		});
	}

	#[test]
	fn reloads_from_any_step_remembered_with_either_algorithm() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, members) = mixed_chain(&crypto, &alternating()).await;
			let a = &members[0];
			let records = all_records(&members);

			for step in &steps {
				let input = hash_input(step);
				for remembered in [Hash::sha384(&input), Hash::sha512(&input)] {
					let chain = reload_chain(
						&crypto,
						steps.clone(),
						records.clone(),
						&a.id(),
						remembered,
					)
					.await
					.unwrap();

					assert_eq!(chain.steps.len(), 5);
					assert_eq!(chain.rejected_steps(), 0);
				}
			}
		});
	}

	#[test]
	fn rejects_a_link_hashing_the_wrong_step_in_a_mixed_chain() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, members) =
				mixed_chain(&crypto, &[Hash::sha512, Hash::sha384]).await;
			let a = &members[0];
			let stranger = member(&crypto, 9).await;
			// links to step 2 with SHA-384, skipping the head (step 3)
			let skipping = raw_step(
				&crypto,
				Some(Hash::sha384(&hash_input(&steps[1]))),
				&[&members[0], &members[1], &members[2], &stranger],
				&[&members[0], &stranger],
			)
			.await;
			steps.push(skipping);
			let mut records = all_records(&members);
			records.push(stranger.record());

			let chain = load_chain(
				&crypto,
				steps,
				records.clone(),
				&a.id(),
				&a.keys.public,
				None,
			)
			.await
			.unwrap();

			assert_eq!(chain.steps.len(), 3);
			assert_eq!(chain.rejected_steps(), 1);
			assert_eq!(code(chain.check_writable()), "steps_rejected");
		});
	}
}

mod chain_rejected_steps {
	use super::*;

	#[test]
	fn is_zero_for_a_clean_chain() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, _, _) = loaded_with_forged_steps(&crypto, 0).await;

			assert_eq!(chain.rejected_steps(), 0);
			assert!(chain.rejected_reason().is_none());
			assert!(chain.check_writable().is_ok());
		});
	}

	#[test]
	fn counts_every_step_from_the_first_rejected_one() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, _, _) = loaded_with_forged_steps(&crypto, 2).await;

			assert_eq!(chain.rejected_steps(), 2);
			assert!(chain.rejected_reason().is_some());
		});
	}

	#[test]
	fn keeps_trusting_the_last_good_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, a, c) = loaded_with_forged_steps(&crypto, 1).await;

			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
		});
	}

	#[test]
	fn blocks_writing() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, _, _) = loaded_with_forged_steps(&crypto, 1).await;

			assert_eq!(code(chain.check_writable()), "steps_rejected");
		});
	}

	#[test]
	fn a_clean_chain_can_add_a_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, _, c) = loaded_with_forged_steps(&crypto, 0).await;
			let d = member(&crypto, 4).await;

			let result = create_next_step_adding_passkey(
				&crypto,
				&chain,
				d.entry(),
				c.chain_signer(),
				d.chain_signer(),
			)
			.await;

			assert!(result.is_ok());
		});
	}

	#[test]
	fn blocks_adding_a_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, _, c) = loaded_with_forged_steps(&crypto, 1).await;
			let d = member(&crypto, 4).await;

			let result = create_next_step_adding_passkey(
				&crypto,
				&chain,
				d.entry(),
				c.chain_signer(),
				d.chain_signer(),
			)
			.await;

			assert_eq!(code(result), "steps_rejected");
		});
	}

	#[test]
	fn a_clean_chain_can_remove_a_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, a, c) = loaded_with_forged_steps(&crypto, 0).await;

			let result = create_next_step_removing_passkey(
				&crypto,
				&chain,
				&a.id(),
				c.chain_signer(),
			)
			.await;

			assert!(result.is_ok());
		});
	}

	#[test]
	fn blocks_removing_a_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, a, c) = loaded_with_forged_steps(&crypto, 1).await;

			let result = create_next_step_removing_passkey(
				&crypto,
				&chain,
				&a.id(),
				c.chain_signer(),
			)
			.await;

			assert_eq!(code(result), "steps_rejected");
		});
	}

	#[test]
	fn a_clean_chain_can_append() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, _, c) = loaded_with_forged_steps(&crypto, 0).await;
			let step = removing_a(&crypto, &chain, &c).await;

			assert!(
				chain
					.append(&crypto, step, PasskeyRecords::default())
					.await
					.is_ok()
			);
		});
	}

	#[test]
	fn blocks_appending() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, _, c) = loaded_with_forged_steps(&crypto, 1).await;
			let step = removing_a(&crypto, &chain, &c).await;

			assert_eq!(
				code(chain.append(&crypto, step, PasskeyRecords::default()).await),
				"steps_rejected"
			);
			assert_eq!(chain.steps.len(), 4);
		});
	}
}

mod chain_trusted_passkeys {
	use super::*;

	#[test]
	fn lists_the_passkeys_in_the_last_step() {
		pollster::block_on(async {
			let (steps, records, a, _, c) = proposal_example(&crypto()).await;
			let chain = chain_from(steps, records);

			let ids: Vec<Vec<u8>> = chain
				.trusted_passkeys()
				.unwrap()
				.map(|p| p.credential_id.clone())
				.collect();

			assert_eq!(ids, vec![a.id(), c.id()]);
		});
	}

	#[test]
	fn fails_on_an_empty_chain() {
		let empty = Chain {
			steps: vec![],
			..Default::default()
		};
		assert_eq!(code(empty.trusted_passkeys()), "internal");
	}
}

mod chain_head_hash {
	use super::*;

	#[test]
	fn is_the_hash_of_the_last_step() {
		pollster::block_on(async {
			let (steps, records, _, _, _) = proposal_example(&crypto()).await;
			let expected = hash(&steps[3]);
			let chain = chain_from(steps, records);

			assert_eq!(chain.head_hash().unwrap(), expected);
		});
	}

	#[test]
	fn fails_on_an_empty_chain() {
		let empty = Chain {
			steps: vec![],
			..Default::default()
		};
		assert_eq!(code(empty.head_hash()), "internal");
	}
}

mod chain_packed_steps {
	use super::*;

	#[test]
	fn returns_every_step_in_order() {
		pollster::block_on(async {
			let (steps, records, _, _, _) = proposal_example(&crypto()).await;
			let bytes: Vec<Vec<u8>> = steps.iter().map(|s| s.bytes.clone()).collect();
			let chain = chain_from(steps, records);

			let packed: Vec<Vec<u8>> = chain
				.packed_steps()
				.iter()
				.map(|s| s.bytes.clone())
				.collect();

			assert_eq!(packed, bytes);
		});
	}

	#[test]
	fn can_be_loaded_again() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, records, _, _, c) = proposal_example(&crypto).await;
			let first = load_chain(
				&crypto,
				steps,
				records.clone(),
				&c.id(),
				&c.keys.public,
				None,
			)
			.await
			.unwrap();
			let head = first.head_hash().unwrap();

			let second = load_chain(
				&crypto,
				first.packed_steps(),
				first.passkey_records().clone(),
				&c.id(),
				&c.keys.public,
				Some(head),
			)
			.await
			.unwrap();

			assert_eq!(second.head_hash().unwrap(), head);
		});
	}
}

mod chain_signer_signer {
	use super::*;

	#[test]
	fn lends_its_id_alg_and_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let c = member(&crypto, 3).await;
			let chain_signer = c.chain_signer();

			let signer = chain_signer.signer();

			assert_eq!(signer.kid, c.id().as_slice());
			assert_eq!(signer.alg, c.keys.public.alg());
			assert_eq!(signer.private_key, c.keys.private.as_slice());
		});
	}
}

mod chain_signer_sign_permit {
	use super::*;

	#[test]
	fn signs_the_claims_as_a_cose_sign1_with_the_permit_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let c = member(&crypto, 3).await;

			let bytes = c
				.chain_signer()
				.sign_permit(&crypto, b"claims".to_vec())
				.await
				.unwrap();

			let sign1 = parse_sign1(&bytes, Typ::PermitV1).unwrap();
			assert_eq!(sign1.payload.as_deref(), Some(&b"claims"[..]));
			verify_sign1(&crypto, &sign1, &c.keys.public).await.unwrap();
		});
	}

	#[test]
	fn a_permit_is_not_a_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let c = member(&crypto, 3).await;

			let bytes = c
				.chain_signer()
				.sign_permit(&crypto, b"bytes".to_vec())
				.await
				.unwrap();

			assert!(parse_sign1(&bytes, Typ::StepV1).is_err());
			assert!(parse_sign(&bytes, Typ::StepV1).is_err());
		});
	}
}

mod passkey_new {
	use crate::algorithms::HkdfHash;

	use super::*;

	#[test]
	fn keeps_the_credential_id_and_prf_input() {
		pollster::block_on(async {
			let (passkey, _, _) = new_passkey(&crypto()).await;
			assert_eq!(passkey.credential_id, CREDENTIAL_ID.to_vec());
			assert_eq!(passkey.prf_input, PRF_INPUT.to_vec());
		});
	}

	#[test]
	fn chain_signing_key_matches_the_listed_public_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, signer, _) = new_passkey(&crypto).await;

			let bytes = signer.sign_permit(&crypto, b"data".to_vec()).await.unwrap();

			assert_eq!(signer.id, CREDENTIAL_ID.to_vec());
			assert_eq!(signer.alg, passkey.chain_signing_key.alg());
			let sign1 = parse_sign1(&bytes, Typ::PermitV1).unwrap();
			verify_sign1(&crypto, &sign1, &passkey.chain_signing_key)
				.await
				.unwrap();
		});
	}

	#[test]
	fn ecdh_key_matches_the_listed_public_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, _, ecdh_private) = new_passkey(&crypto).await;
			let PublicKey::Ec2(curve, public) = passkey.recipient_key.public();
			let other = crypto.ecdh_generate(*curve).await.unwrap();

			let mine = crypto
				.ecdh(*curve, &ecdh_private, &other.public)
				.await
				.unwrap();
			let theirs = crypto.ecdh(*curve, &other.private, public).await.unwrap();

			assert_eq!(mine, theirs);
		});
	}

	/// Readers use what's stored, so a passkey made before an algorithm
	/// change keeps working.
	#[test]
	fn makes_keys_with_the_current_algs() {
		pollster::block_on(async {
			let (passkey, _, _) = new_passkey(&crypto()).await;

			assert_eq!(passkey.chain_signing_key.alg(), SignAlg::CURRENT);
			assert_eq!(passkey.recipient_key.alg(), KeyAgreementAlg::CURRENT);
			assert!(matches!(
				passkey.recipient_key.public(),
				PublicKey::Ec2(curve, _) if *curve == Curve::CURRENT
			));
		});
	}

	/// Each one only opens with the key from the PRF output, the private
	/// key typ, and this passkey's credential ID and role.
	#[test]
	fn encrypts_each_private_key_as_a_cose_encrypt0() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, signer, ecdh_private) = new_passkey(&crypto).await;
			let wrapping_key = crypto
				.hkdf(
					HkdfHash::Sha384,
					&PRF_OUTPUT,
					&passkey.hkdf_input,
					HKDF_INFO,
				)
				.await
				.unwrap();

			for (name, bytes, role, expected) in [
				(
					"chain signing",
					&passkey.chain_signing_private_key_encrypted,
					&b"chain-sign"[..],
					&signer.key,
				),
				(
					"ecdh",
					&passkey.recipient_private_key_encrypted,
					&b"ecdh"[..],
					&ecdh_private,
				),
			] {
				let aad = [CREDENTIAL_ID.as_slice(), role].concat();
				let opened =
					decrypt0(&crypto, bytes, Typ::PrivateKeyV1, &wrapping_key, &aad)
						.await
						.unwrap();
				assert_eq!(&opened, expected, "{name}");

				let other_role = [CREDENTIAL_ID.as_slice(), b"other"].concat();
				let wrong = decrypt0(
					&crypto,
					bytes,
					Typ::PrivateKeyV1,
					&wrapping_key,
					&other_role,
				)
				.await;
				assert!(wrong.is_err(), "{name}");
				let wrong_typ =
					decrypt0(&crypto, bytes, Typ::EncryptedV1, &wrapping_key, &aad).await;
				assert!(wrong_typ.is_err(), "{name}");
			}
		});
	}

	#[test]
	fn never_stores_the_prf_output() {
		pollster::block_on(async {
			let (passkey, _, _) = new_passkey(&crypto()).await;
			assert!(!contains(&pack(&passkey), &PRF_OUTPUT));
		});
	}

	#[test]
	fn never_stores_the_private_keys_in_the_clear() {
		pollster::block_on(async {
			let (passkey, signer, ecdh_private) = new_passkey(&crypto()).await;
			let packed = pack(&passkey);

			assert!(!contains(&packed, &signer.key));
			assert!(!contains(&packed, &ecdh_private));
		});
	}

	#[test]
	fn never_stores_the_wrapping_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, _, _) = new_passkey(&crypto).await;
			let wrapping_key = crypto
				.hkdf(
					HkdfHash::Sha384,
					&PRF_OUTPUT,
					&passkey.hkdf_input,
					HKDF_INFO,
				)
				.await
				.unwrap();

			assert!(!contains(&pack(&passkey), &wrapping_key));
		});
	}

	#[test]
	fn uses_a_fresh_salt_each_time() {
		pollster::block_on(async {
			let crypto = crypto();
			let (first, _, _) = new_passkey(&crypto).await;
			let (second, _, _) = new_passkey(&crypto).await;

			assert_ne!(first.hkdf_input, second.hkdf_input);
			assert_ne!(
				first.chain_signing_private_key_encrypted,
				second.chain_signing_private_key_encrypted
			);
		});
	}
}

mod passkey_unlock {
	use crate::algorithms::HkdfHash;

	use super::*;

	#[test]
	fn returns_the_keys_from_new() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, signer, ecdh_private) = new_passkey(&crypto).await;

			let unlocked = passkey.unlock(&crypto, &PRF_OUTPUT).await.unwrap();

			assert_eq!(unlocked.signer.id, signer.id);
			assert_eq!(unlocked.signer.key, signer.key);
			assert_eq!(unlocked.signer.alg, passkey.chain_signing_key.alg());
			assert_eq!(unlocked.recipient_private_key, ecdh_private);
		});
	}

	#[test]
	fn fails_with_a_wrong_prf_output() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, _, _) = new_passkey(&crypto).await;

			assert_eq!(
				code(passkey.unlock(&crypto, &[6; 32]).await),
				"unlock_failed"
			);
		});
	}

	#[test]
	fn fails_if_the_private_keys_are_swapped() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, _, _) = new_passkey(&crypto).await;
			let swapped = Passkey {
				chain_signing_private_key_encrypted: passkey
					.recipient_private_key_encrypted
					.clone(),
				recipient_private_key_encrypted: passkey
					.chain_signing_private_key_encrypted
					.clone(),
				..passkey
			};

			let result = swapped.unlock(&crypto, &PRF_OUTPUT).await;
			assert_eq!(code(result), "unlock_failed");
		});
	}

	#[test]
	fn fails_under_another_credential_id() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, _, _) = new_passkey(&crypto).await;
			let moved = Passkey {
				credential_id: vec![9; 16],
				..passkey
			};

			assert_eq!(
				code(moved.unlock(&crypto, &PRF_OUTPUT).await),
				"unlock_failed"
			);
		});
	}

	#[test]
	fn fails_if_the_hkdf_input_is_changed() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, _, _) = new_passkey(&crypto).await;
			let changed = Passkey {
				hkdf_input: vec![0; 32],
				..passkey
			};

			let result = changed.unlock(&crypto, &PRF_OUTPUT).await;
			assert_eq!(code(result), "unlock_failed");
		});
	}

	#[test]
	fn fails_if_a_ciphertext_is_changed() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut passkey, _, _) = new_passkey(&crypto).await;
			let last = passkey.chain_signing_private_key_encrypted.len() - 1;
			passkey.chain_signing_private_key_encrypted[last] ^= 1;

			let result = passkey.unlock(&crypto, &PRF_OUTPUT).await;
			assert_eq!(code(result), "unlock_failed");
		});
	}

	#[test]
	fn fails_if_the_listed_chain_signing_key_is_swapped() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, _, _) = new_passkey(&crypto).await;
			let other = generate_signing_key(&crypto, SignAlg::CURRENT)
				.await
				.unwrap();
			let swapped = Passkey {
				chain_signing_key: other.public,
				..passkey
			};

			let result = swapped.unlock(&crypto, &PRF_OUTPUT).await;
			assert_eq!(code(result), "unlock_failed");
		});
	}

	#[test]
	fn fails_if_the_listed_ecdh_key_is_swapped() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, _, _) = new_passkey(&crypto).await;
			let other = generate_recipient_key(
				&crypto,
				KeyAgreementAlg::CURRENT,
				Curve::CURRENT,
			)
			.await
			.unwrap();
			let swapped = Passkey {
				recipient_key: other.public,
				..passkey
			};

			let result = swapped.unlock(&crypto, &PRF_OUTPUT).await;
			assert_eq!(code(result), "unlock_failed");
		});
	}

	/// The private key typ is checked, so another kind of encrypted object
	/// can't stand in for a private key.
	#[test]
	fn fails_if_a_private_key_isnt_a_private_key_object() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, signer, _) = new_passkey(&crypto).await;
			let wrapping_key = crypto
				.hkdf(
					HkdfHash::Sha384,
					&PRF_OUTPUT,
					&passkey.hkdf_input,
					HKDF_INFO,
				)
				.await
				.unwrap();
			let aad = [CREDENTIAL_ID.as_slice(), b"chain-sign"].concat();
			let other_typ = crate::cose::encryption::encrypt0(
				&crypto,
				EncryptAlg::CURRENT,
				Typ::EncryptedV1,
				&wrapping_key,
				&signer.key,
				&aad,
			)
			.await
			.unwrap();
			let swapped = Passkey {
				chain_signing_private_key_encrypted: other_typ,
				..passkey
			};

			let result = swapped.unlock(&crypto, &PRF_OUTPUT).await;
			assert_eq!(code(result), "invalid_input");
		});
	}

	/// Only a failed decryption means the wrong passkey. A key stored by a
	/// newer version says so, instead of looking like a wrong PRF output.
	#[test]
	fn reports_a_newer_private_key_as_an_unsupported_version() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, _, _) = new_passkey(&crypto).await;
			let newer_signing = Passkey {
				chain_signing_private_key_encrypted: with_private_key_version(
					&passkey.chain_signing_private_key_encrypted,
					2,
				),
				..passkey.clone()
			};
			let newer_ecdh = Passkey {
				recipient_private_key_encrypted: with_private_key_version(
					&passkey.recipient_private_key_encrypted,
					2,
				),
				..passkey
			};

			for (name, passkey) in [
				("chain signing key", newer_signing),
				("ECDH key", newer_ecdh),
			] {
				let result = passkey.unlock(&crypto, &PRF_OUTPUT).await;
				assert!(
					matches!(result, Err(Error::UnsupportedVersion(2))),
					"{name}"
				);
			}
		});
	}
}

mod unlock_passkey {
	use super::*;

	#[test]
	fn finds_my_passkey_in_the_chain() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = real_member(&crypto, 1).await;
			let b = real_member(&crypto, 2).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;
			let s2 = raw_step(&crypto, Some(hash(&s1)), &[&a, &b], &[&a, &b]).await;

			let (passkey, unlocked) = unlock_passkey(
				&crypto,
				&[s1, s2],
				&records(&[&a, &b]),
				&b.id(),
				&PRF_OUTPUT,
			)
			.await
			.unwrap();

			assert_eq!(passkey.credential_id, b.id());
			assert_eq!(unlocked.signer.key, b.keys.private);
		});
	}

	#[test]
	fn fails_with_a_wrong_prf_output() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = real_member(&crypto, 1).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;

			let result =
				unlock_passkey(&crypto, &[s1], &records(&[&a]), &a.id(), &[6; 32])
					.await;

			assert_eq!(code(result), "unlock_failed");
		});
	}

	#[test]
	fn fails_if_my_passkey_isnt_listed() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = real_member(&crypto, 1).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;

			let result =
				unlock_passkey(&crypto, &[s1], &records(&[&a]), &[7; 16], &PRF_OUTPUT)
					.await;

			assert_eq!(code(result), "unlock_failed");
		});
	}

	#[test]
	fn skips_an_entry_with_my_id_that_isnt_mine() {
		pollster::block_on(async {
			let crypto = crypto();
			let c = real_member(&crypto, 3).await;
			let stranger = real_member(&crypto, 9).await;
			let fake_c = stranger.posing_as(c.id());
			let s1 = raw_step(&crypto, None, &[&fake_c], &[&fake_c]).await;
			let s2 = raw_step(&crypto, Some(hash(&s1)), &[&c], &[&c]).await;

			let (_, unlocked) = unlock_passkey(
				&crypto,
				&[s1, s2],
				&records(&[&fake_c, &c]),
				&c.id(),
				&PRF_OUTPUT,
			)
			.await
			.unwrap();

			assert_eq!(unlocked.signer.key, c.keys.private);
		});
	}
}

mod unlocked_decrypt {
	use super::*;

	#[test]
	fn opens_what_was_encrypted_for_the_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, unlocked) = new_unlocked(&crypto).await;
			let bytes = encrypt_for(&crypto, &[(&CREDENTIAL_ID[..], &passkey)]).await;

			let plaintext = unlocked.decrypt(&crypto, &bytes, AAD).await.unwrap();

			assert_eq!(plaintext, PLAINTEXT);
		});
	}

	#[test]
	fn opens_after_a_passkey_login() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, _) = new_unlocked(&crypto).await;
			let bytes = encrypt_for(&crypto, &[(&CREDENTIAL_ID[..], &passkey)]).await;

			let unlocked = passkey.unlock(&crypto, &PRF_OUTPUT).await.unwrap();
			let plaintext = unlocked.decrypt(&crypto, &bytes, AAD).await.unwrap();

			assert_eq!(plaintext, PLAINTEXT);
		});
	}

	#[test]
	fn opens_with_the_key_listed_in_the_chain() {
		// Writers find the recipient's key in the chain's last step.
		pollster::block_on(async {
			let crypto = crypto();
			let a = real_member(&crypto, 1).await;
			let b = real_member(&crypto, 2).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;
			let s2 = raw_step(&crypto, Some(hash(&s1)), &[&a, &b], &[&a, &b]).await;
			let (_, unlocked) = unlock_passkey(
				&crypto,
				&[s1, s2],
				&records(&[&a, &b]),
				&b.id(),
				&PRF_OUTPUT,
			)
			.await
			.unwrap();
			let id = b.id();
			let bytes = encrypt_for(&crypto, &[(&id[..], &b.entry)]).await;

			let plaintext = unlocked.decrypt(&crypto, &bytes, AAD).await.unwrap();

			assert_eq!(plaintext, PLAINTEXT);
		});
	}

	/// Its kid is the credential ID, so it looks for its own entry.
	#[test]
	fn opens_only_its_own_entry() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, unlocked) = new_unlocked(&crypto).await;
			let (other, _) = new_unlocked(&crypto).await;
			let elsewhere = [9u8; 16];
			let bytes = encrypt_for(&crypto, &[(&elsewhere[..], &other)]).await;

			let result = unlocked.decrypt(&crypto, &bytes, AAD).await;

			assert_eq!(code(result), "invalid_input");
			let mine = encrypt_for(
				&crypto,
				&[(&elsewhere[..], &other), (&CREDENTIAL_ID[..], &passkey)],
			)
			.await;
			assert_eq!(
				unlocked.decrypt(&crypto, &mine, AAD).await.unwrap(),
				PLAINTEXT
			);
		});
	}

	#[test]
	fn refuses_an_entry_made_for_another_passkey_under_its_id() {
		pollster::block_on(async {
			let crypto = crypto();
			let (_, unlocked) = new_unlocked(&crypto).await;
			let (other, _) = new_unlocked(&crypto).await;
			let bytes = encrypt_for(&crypto, &[(&CREDENTIAL_ID[..], &other)]).await;

			let result = unlocked.decrypt(&crypto, &bytes, AAD).await;

			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn refuses_other_external_aad() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, unlocked) = new_unlocked(&crypto).await;
			let bytes = encrypt_for(&crypto, &[(&CREDENTIAL_ID[..], &passkey)]).await;

			let result = unlocked.decrypt(&crypto, &bytes, b"other header").await;

			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn refuses_another_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, unlocked) = new_unlocked(&crypto).await;
			let recipients = [Recipient {
				kid: &CREDENTIAL_ID[..],
				key: &passkey.recipient_key,
			}];
			let bytes = encrypt(
				&crypto,
				EncryptAlg::CURRENT,
				Typ::PrivateKeyV1,
				&recipients,
				PLAINTEXT,
				AAD,
			)
			.await
			.unwrap();

			let result = unlocked.decrypt(&crypto, &bytes, AAD).await;

			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn refuses_bytes_that_are_not_an_encrypted_object() {
		pollster::block_on(async {
			let crypto = crypto();
			let (_, unlocked) = new_unlocked(&crypto).await;

			for bytes in [&b""[..], b"garbage"] {
				let result = unlocked.decrypt(&crypto, bytes, AAD).await;
				assert_eq!(code(result), "invalid_input");
			}
		});
	}
}

mod step_typ {
	use super::*;

	#[test]
	fn every_new_step_has_exactly_the_v1_step_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let (_, first, _) = one_passkey_chain(&crypto).await;
			let (_, adding, _, _) = adding_step(&crypto).await;
			let (_, removing, _) = removing_step(&crypto).await;

			for (name, step) in [
				("first", &first),
				("adding", &adding.packed),
				("removing", &removing.packed),
			] {
				let sign = CoseSign::from_tagged_slice(&step.bytes).unwrap();
				assert_eq!(sign.protected.header, step_protected(), "{name}");
			}
		});
	}

	/// The typ is in the protected header, which every signature and the step
	/// hash cover, so it can't be changed without breaking both.
	#[test]
	fn the_typ_is_in_the_signed_and_hashed_bytes() {
		pollster::block_on(async {
			let crypto = crypto();
			let (_, step, first_keys, _) = adding_step(&crypto).await;

			assert!(contains(
				&hash_input(&step.packed),
				Typ::StepV1.as_str().as_bytes()
			));
			assert_eq!(step.hash, hash(&step.packed));
			assert!(verifies(&crypto, &first_keys, &step, 0).await);
		});
	}

	#[test]
	fn append_rejects_a_correctly_signed_step_with_another_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let typ = Typ::StepV1.as_str();
			for (name, typ, expected) in [
				(
					"v=0",
					Some(Value::Text(typ.replace("v=1", "v=0"))),
					"unsupported_version",
				),
				(
					"v=2",
					Some(Value::Text(typ.replace("v=1", "v=2"))),
					"unsupported_version",
				),
				(
					"no version",
					Some(Value::Text(typ.replace("; v=1", ""))),
					"invalid_step",
				),
				(
					"permit typ",
					Some(Value::Text(Typ::PermitV1.as_str().into())),
					"invalid_step",
				),
				("not text", Some(Value::from(1)), "invalid_step"),
				("missing", None, "invalid_step"),
			] {
				let (mut chain, a) = chain_started_by(&crypto, 1).await;
				let b = member(&crypto, 2).await;
				let step =
					step_with_typ(&crypto, typ, last_hash(&chain), &[&a, &b], &[&a, &b])
						.await;

				let result = chain.append(&crypto, step, records(&[&b])).await;

				assert_eq!(code(result), expected, "{name}");
				assert_eq!(chain.steps.len(), 1, "{name}");
			}
		});
	}

	/// The version moved to the typ, so an old-style body is refused too.
	#[test]
	fn append_rejects_a_correctly_signed_body_with_a_version_field() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let body = pack(&StepBodyWith {
				version: 1,
				prev: last_hash(&chain),
				passkey_records: hashes(&[&a, &b]),
			});
			let step = signed_body(&crypto, body, &[&a, &b]).await;

			let result = chain.append(&crypto, step, records(&[&b])).await;

			assert_eq!(code(result), "invalid_step");
			assert_eq!(chain.steps.len(), 1);
		});
	}

	#[test]
	fn load_keeps_reading_up_to_a_step_from_a_newer_version() {
		// An old client meeting a newer client's step reads on from the last
		// step it understands, and only writing is blocked.
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, records, a, _, c) = proposal_example(&crypto).await;
			let newer = step_with_typ(
				&crypto,
				Some(newer_typ()),
				Some(hash(&steps[3])),
				&[&a, &c],
				&[&c],
			)
			.await;
			steps.push(newer);

			let chain = load_chain(
				&crypto,
				steps,
				records.clone(),
				&c.id(),
				&c.keys.public,
				None,
			)
			.await
			.unwrap();

			assert_eq!(chain.rejected_steps(), 1);
			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
			assert_eq!(rejection_code(&chain), Some("unsupported_version"));
		});
	}

	#[test]
	fn load_fails_if_the_step_my_passkey_joined_in_has_an_unknown_version() {
		// The join step is the anchor every later step is checked against, so
		// there's nothing to fall back to. A newer step can't be read, so it
		// may be the one, and the error says an update is needed.
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let first =
				step_with_typ(&crypto, Some(newer_typ()), None, &[&a], &[&a]).await;

			let result = load_chain(
				&crypto,
				vec![first],
				records(&[&a]),
				&a.id(),
				&a.keys.public,
				None,
			)
			.await;

			assert_eq!(code(result), "unsupported_version");
		});
	}

	#[test]
	fn load_without_my_join_step_is_still_invalid() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let stranger = member(&crypto, 9).await;
			let s1 = raw_step(&crypto, None, &[&stranger], &[&stranger]).await;

			let result = load_chain(
				&crypto,
				vec![s1],
				records(&[&a, &stranger]),
				&a.id(),
				&a.keys.public,
				None,
			)
			.await;

			assert_eq!(code(result), "invalid_step");
		});
	}

	#[test]
	fn reload_keeps_reading_up_to_a_step_from_a_newer_version() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, records, a, _, c) = proposal_example(&crypto).await;
			let step_4 = hash(&steps[3]);
			steps.push(
				step_with_typ(
					&crypto,
					Some(newer_typ()),
					Some(step_4),
					&[&a, &c],
					&[&c],
				)
				.await,
			);

			let chain =
				reload_chain(&crypto, steps, records.clone(), &c.id(), step_4)
					.await
					.unwrap();

			assert_eq!(chain.rejected_steps(), 1);
			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
			assert_eq!(rejection_code(&chain), Some("unsupported_version"));
		});
	}
}

mod unverified_passkeys {
	use super::*;

	#[test]
	fn is_empty_without_steps() {
		assert!(
			super::unverified_passkeys(&[], &PasskeyRecords::default()).is_empty()
		);
	}

	#[test]
	fn lists_the_first_steps_passkey_with_its_prf_input() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;

			let found = super::unverified_passkeys(&[s1], &records(&[&a]));

			assert_eq!(prf_inputs(&found), vec![(a.id(), vec![1; 32])]);
		});
	}

	#[test]
	fn matches_what_a_real_passkey_was_made_with() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, signer, _) = new_passkey(&crypto).await;
			let (chain, packed, _) =
				create_chain(&crypto, passkey, signer).await.unwrap();

			let found =
				super::unverified_passkeys(&[packed], chain.passkey_records());

			assert_eq!(
				prf_inputs(&found),
				vec![(CREDENTIAL_ID.to_vec(), PRF_INPUT.to_vec())]
			);
		});
	}

	#[test]
	fn lists_every_passkey_once_even_across_many_steps() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, records, a, b, c) = proposal_example(&crypto).await;

			let found = super::unverified_passkeys(&steps, &records);

			assert_eq!(found.len(), 3);
			assert_eq!(
				prf_inputs(&found),
				vec![
					(a.id(), vec![1; 32]),
					(b.id(), vec![2; 32]),
					(c.id(), vec![3; 32])
				]
			);
		});
	}

	#[test]
	fn still_lists_a_passkey_the_last_step_removed() {
		// So a removed passkey's login gets as far as `load`, which explains
		// it with passkey_not_trusted.
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, records, _, b, _) = proposal_example(&crypto).await;

			let found = super::unverified_passkeys(&steps, &records);

			assert!(found.iter().any(|p| p.credential_id == b.id()));
		});
	}

	#[test]
	fn still_lists_my_passkey_when_a_forged_last_step_leaves_it_out() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, mut records, a, _, c) = proposal_example(&crypto).await;
			let stranger = member(&crypto, 9).await;
			let prev = Some(hash(steps.last().unwrap()));
			steps.push(raw_step(&crypto, prev, &[&stranger], &[&stranger]).await);
			records.push(stranger.record());

			let found = super::unverified_passkeys(&steps, &records);

			let ids = ids(&found);
			assert!(ids.contains(&a.id()));
			assert!(ids.contains(&c.id()));
			assert!(ids.contains(&stranger.id()));
		});
	}

	#[test]
	fn skips_a_step_that_cant_be_read() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;
			let garbage = PackedStep {
				bytes: b"not a step".to_vec(),
			};

			let found = super::unverified_passkeys(&[s1, garbage], &records(&[&a]));

			assert_eq!(prf_inputs(&found), vec![(a.id(), vec![1; 32])]);
		});
	}

	#[test]
	fn is_empty_when_no_step_can_be_read() {
		let garbage = PackedStep {
			bytes: b"not a step".to_vec(),
		};

		assert!(
			super::unverified_passkeys(&[garbage], &PasskeyRecords::default())
				.is_empty()
		);
	}

	#[test]
	fn keeps_the_newest_entry_for_a_credential_id() {
		// Entries can't change in a valid chain, but these steps aren't checked,
		// so the newest one is what a client would see if it later loads.
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let a_changed = Member {
				entry: Passkey {
					prf_input: vec![7; 32],
					..a.entry()
				},
				keys: copy_keys(&a.keys),
			};
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;
			let s2 = raw_step(&crypto, Some(hash(&s1)), &[&a_changed], &[&a]).await;

			let found =
				super::unverified_passkeys(&[s1, s2], &records(&[&a, &a_changed]));

			assert_eq!(prf_inputs(&found), vec![(a.id(), vec![7; 32])]);
		});
	}

	#[test]
	fn doesnt_check_signatures() {
		// Nothing is verified: the result is only for choosing what to prompt.
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let unsigned = fake_signed(
				pack(&StepBody {
					prev: None,
					passkey_records: hashes(&[&a]),
				}),
				&[],
			);

			let found = super::unverified_passkeys(&[unsigned], &records(&[&a]));

			assert_eq!(ids(&found), vec![a.id()]);
		});
	}

	/// Only steps are read, so a permit or a step of another version adds
	/// nothing.
	#[test]
	fn skips_what_isnt_a_v1_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;
			let newer =
				step_with_typ(&crypto, Some(newer_typ()), None, &[&b], &[&b]).await;
			let permit = PackedStep {
				bytes: a.chain_signer().sign_permit(&crypto, vec![]).await.unwrap(),
			};

			let found =
				super::unverified_passkeys(&[s1, newer, permit], &records(&[&a, &b]));

			assert_eq!(ids(&found), vec![a.id()]);
		});
	}

	#[test]
	fn skips_a_step_whose_record_is_missing() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, a, b, c) = proposal_example(&crypto).await;

			let found = super::unverified_passkeys(&steps, &records(&[&a, &b]));

			assert_eq!(ids(&found), vec![a.id(), b.id()]);
			assert!(!ids(&found).contains(&c.id()));
		});
	}
}

mod passkey_records {
	use super::*;

	/// A passkey that stays trusted is listed by the same record in every
	/// step, so the chain holds one record per passkey, however many steps.
	#[test]
	fn an_unchanged_passkey_keeps_its_record() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let c = member(&crypto, 3).await;
			for new in [&b, &c] {
				let (step, record) = create_next_step_adding_passkey(
					&crypto,
					&chain,
					new.entry(),
					a.chain_signer(),
					new.chain_signer(),
				)
				.await
				.unwrap();
				chain
					.append(&crypto, step, PasskeyRecords::from(vec![record]))
					.await
					.unwrap();
			}
			let step = create_next_step_removing_passkey(
				&crypto,
				&chain,
				&b.id(),
				a.chain_signer(),
			)
			.await
			.unwrap();
			chain
				.append(&crypto, step, PasskeyRecords::default())
				.await
				.unwrap();

			let a_hash = a.record().hash().clone();
			for step in &chain.steps {
				assert_eq!(step.body.passkey_records[0], a_hash);
			}
			assert_eq!(chain.steps.len(), 4);
			assert_eq!(chain.passkey_records().iter().count(), 3);
		});
	}

	#[test]
	fn load_stops_at_a_step_whose_record_is_missing() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, records, a, _, c) = proposal_example(&crypto).await;
			let d = member(&crypto, 4).await;
			let prev = Some(hash(&steps[3]));
			steps.push(raw_step(&crypto, prev, &[&a, &c, &d], &[&c, &d]).await);

			let without_d = load_chain(
				&crypto,
				steps.clone(),
				records.clone(),
				&c.id(),
				&c.keys.public,
				None,
			)
			.await
			.unwrap();
			let mut with_d = records;
			with_d.push(d.record());
			let complete =
				load_chain(&crypto, steps, with_d, &c.id(), &c.keys.public, None)
					.await
					.unwrap();

			assert_eq!(without_d.rejected_steps(), 1);
			assert_eq!(trusted_ids(&without_d), vec![a.id(), c.id()]);
			assert_eq!(rejection_code(&without_d), Some("invalid_step"));
			assert_eq!(complete.rejected_steps(), 0);
			assert_eq!(trusted_ids(&complete), vec![a.id(), c.id(), d.id()]);
		});
	}

	#[test]
	fn append_refuses_a_step_whose_record_is_missing() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let step =
				raw_step(&crypto, last_hash(&chain), &[&a, &b], &[&a, &b]).await;

			let result = chain
				.append(&crypto, step.clone(), PasskeyRecords::default())
				.await;

			assert_eq!(code(result), "invalid_step");
			assert_eq!(chain.steps.len(), 1);
			chain.append(&crypto, step, records(&[&b])).await.unwrap();
			assert_eq!(trusted_ids(&chain), vec![a.id(), b.id()]);
		});
	}

	/// The step is signed over the record's hash, so a different record under
	/// the same credential ID isn't found, and the chain keeps nothing of it.
	#[test]
	fn append_refuses_a_record_that_doesnt_match_the_listed_hash() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let stranger = member(&crypto, 9).await;
			let impostor = stranger.posing_as(b.id());
			let step =
				raw_step(&crypto, last_hash(&chain), &[&a, &b], &[&a, &b]).await;

			let result = chain.append(&crypto, step, records(&[&impostor])).await;

			assert_eq!(code(result), "invalid_step");
			assert_eq!(chain.steps.len(), 1);
			assert_eq!(chain.passkey_records().iter().count(), 1);
		});
	}

	/// A record is kept byte for byte, so a field this version doesn't know
	/// survives when a later step lists the passkey again (011).
	#[test]
	fn keeps_a_record_with_an_unknown_field_as_it_is() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let newer = with_unknown_field(&a);
			let body = StepBody {
				prev: None,
				passkey_records: vec![newer.hash().clone()],
			};
			let s1 = build_step(&crypto, &body, &[a.chain_signer()])
				.await
				.unwrap();
			let mut chain = load_chain(
				&crypto,
				vec![s1],
				PasskeyRecords::from(vec![newer.clone()]),
				&a.id(),
				&a.keys.public,
				None,
			)
			.await
			.unwrap();

			let (step, record) = create_next_step_adding_passkey(
				&crypto,
				&chain,
				b.entry(),
				a.chain_signer(),
				b.chain_signer(),
			)
			.await
			.unwrap();
			chain
				.append(&crypto, step, PasskeyRecords::from(vec![record]))
				.await
				.unwrap();

			let listed = &chain.steps[1].body.passkey_records[0];
			assert_eq!(listed, newer.hash());
			let kept = chain.passkey_records().find(listed).unwrap();
			assert_eq!(kept.to_bytes(), newer.to_bytes());
		});
	}

	/// A record that parses like the passkey's current one, but with other
	/// bytes, is still a changed passkey: one trusted passkey can't swap
	/// another's record, even in fields this version doesn't read.
	#[test]
	fn append_refuses_a_record_that_parses_alike_but_isnt_the_same() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a, b) = a_and_b(&crypto).await;
			let changed_b = with_unknown_field(&b);

			for signers in [
				vec![a.chain_signer()],
				vec![a.chain_signer(), b.chain_signer()],
			] {
				let step =
					listing_b_as(&crypto, &chain, &a, &changed_b, &signers).await;

				let result = chain
					.append(&crypto, step, PasskeyRecords::from(vec![changed_b.clone()]))
					.await;

				assert_eq!(code(result), "invalid_step");
				assert_eq!(chain.steps.len(), 2);
			}
		});
	}

	/// What counts is the record's bytes, not which hash names it: the same
	/// record named by SHA-512 is the same passkey, unchanged.
	#[test]
	fn accepts_the_same_record_named_by_another_hash() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a, b) = a_and_b(&crypto).await;
			let body = StepBody {
				prev: last_hash(&chain),
				passkey_records: vec![
					a.record().hash().clone(),
					Hash::sha512(&b.record().to_bytes()),
				],
			};
			let step = build_step(&crypto, &body, &[a.chain_signer()])
				.await
				.unwrap();

			chain
				.append(&crypto, step, PasskeyRecords::default())
				.await
				.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), b.id()]);
		});
	}

	#[test]
	fn unlock_skips_a_step_whose_record_is_missing() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = real_member(&crypto, 1).await;
			let b = real_member(&crypto, 2).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;
			let s2 = raw_step(&crypto, Some(hash(&s1)), &[&a, &b], &[&a, &b]).await;

			let result = unlock_passkey(
				&crypto,
				&[s1, s2],
				&records(&[&a]),
				&b.id(),
				&PRF_OUTPUT,
			)
			.await;

			assert_eq!(code(result), "unlock_failed");
		});
	}
}

// ==================================================================
// Helpers
// ==================================================================

const CREDENTIAL_ID: [u8; 16] = [1; 16];
const PRF_INPUT: [u8; 32] = [4; 32];
const PRF_OUTPUT: [u8; 32] = [5; 32];
const PLAINTEXT: &[u8] = b"the wallet";
const AAD: &[u8] = b"object header";
/// Written out here rather than imported, so the tests pin the format.
const TYP: i64 = 16;

/// A passkey's chain signing key pair.
type SigningPair = KeyPair<SigningKey>;

fn crypto() -> TestCrypto {
	TestCrypto::new(&[0; 32])
}

fn pack<T: Serialize>(value: &T) -> Vec<u8> {
	let mut bytes = Vec::new();
	ciborium::into_writer(value, &mut bytes).unwrap();
	bytes
}

fn cbor_value(bytes: &[u8]) -> Value {
	ciborium::from_reader(bytes).unwrap()
}

fn field<'a>(map: &'a Value, name: &str) -> &'a Value {
	let Value::Map(entries) = map else {
		panic!("expected a CBOR map");
	};
	entries
		.iter()
		.find(|(key, _)| matches!(key, Value::Text(text) if text == name))
		.map(|(_, value)| value)
		.unwrap_or_else(|| panic!("missing field {name}"))
}

/// The integer under `label` in a CBOR map with integer labels.
fn field_int(map: &Value, label: i64) -> Option<i64> {
	let Value::Map(entries) = map else {
		panic!("expected a CBOR map");
	};
	entries
		.iter()
		.find(|(key, _)| *key == Value::from(label))
		.and_then(|(_, value)| value.as_integer())
		.and_then(|i| i64::try_from(i).ok())
}

fn step_body() -> StepBody {
	StepBody {
		prev: Some(sample_prev()),
		passkey_records: sample_records()
			.iter()
			.map(|r| r.hash().clone())
			.collect(),
	}
}

/// The records `step_body()` lists: passkeys 1 and 2.
fn sample_records() -> PasskeyRecords {
	records_for(&[passkey(1), passkey(2)])
}

/// A record for each passkey, encoded the way `PasskeyRecord::new` does.
fn records_for(passkeys: &[Passkey]) -> PasskeyRecords {
	PasskeyRecords::from(
		passkeys
			.iter()
			.map(|p| PasskeyRecord::new(p.clone()).unwrap())
			.collect::<Vec<_>>(),
	)
}

/// `step_body()` as a step, with fake signatures from passkeys 1 and 2.
fn packed_sample() -> PackedStep {
	fake_signed(pack(&step_body()), &[1, 2])
}

/// A `COSE_Sign` with the step typ, `payload`, and a fake signature for each
/// of `ids`: the right shape, but signing nothing.
fn fake_signed(payload: Vec<u8>, ids: &[u8]) -> PackedStep {
	let mut sign = CoseSignBuilder::new()
		.protected(step_protected())
		.payload(payload)
		.build();
	for id in ids {
		sign.signatures.push(
			CoseSignatureBuilder::new()
				.protected(
					HeaderBuilder::new()
						.algorithm(SignAlg::CURRENT.to_iana())
						.key_id(vec![*id; 16])
						.build(),
				)
				.signature(vec![*id; 64])
				.build(),
		);
	}
	PackedStep {
		bytes: sign.to_tagged_vec().unwrap(),
	}
}

/// The protected header a step is made with: exactly the typ.
fn step_protected() -> Header {
	HeaderBuilder::new()
		.value(TYP, Value::Text(Typ::StepV1.as_str().into()))
		.build()
}

/// The typ a later version of steps might use.
fn newer_typ() -> Value {
	Value::Text(Typ::StepV1.as_str().replace("v=1", "v=2"))
}

/// An encrypted private key as a later version might store it. The typ is
/// read before decrypting, so the rest is left as it was.
fn with_private_key_version(bytes: &[u8], version: u8) -> Vec<u8> {
	let mut encrypt0 = coset::CoseEncrypt0::from_tagged_slice(bytes).unwrap();
	let mut header = encrypt0.protected.header.clone();
	header
		.rest
		.retain(|(label, _)| *label != coset::Label::Int(TYP));
	header.rest.push((
		coset::Label::Int(TYP),
		Value::Text(
			Typ::PrivateKeyV1
				.as_str()
				.replace("v=1", &format!("v={version}")),
		),
	));
	encrypt0.protected = coset::ProtectedHeader {
		original_data: None,
		header,
	};
	encrypt0.to_tagged_vec().unwrap()
}

/// Every byte field is filled with `id`, so passkeys are easy to tell apart.
/// The keys are the right shape for their curve, but not real points.
fn passkey(id: u8) -> Passkey {
	Passkey {
		credential_id: vec![id; 16],
		prf_input: vec![id; 32],
		hkdf_input: vec![id; 32],
		chain_signing_key: signing_key(point(SignAlg::CURRENT.curve(), id)),
		chain_signing_private_key_encrypted: vec![id; 60],
		recipient_key: recipient_key(point(Curve::CURRENT, id)),
		recipient_private_key_encrypted: vec![id; 60],
	}
}

fn point(curve: Curve, fill: u8) -> Vec<u8> {
	[vec![0x04], vec![fill; 2 * curve.coordinate_size()]].concat()
}

fn signing_key(public: Vec<u8>) -> SigningKey {
	SigningKey::new(
		PublicKey::Ec2(SignAlg::CURRENT.curve(), public),
		SignAlg::CURRENT,
	)
	.unwrap()
}

fn recipient_key(public: Vec<u8>) -> RecipientKey {
	RecipientKey::new(
		PublicKey::Ec2(Curve::CURRENT, public),
		KeyAgreementAlg::CURRENT,
	)
	.unwrap()
}

/// Like `passkey(id)`, but with a real chain signing key pair.
async fn passkey_with_keys(
	crypto: &TestCrypto,
	id: u8,
) -> (Passkey, SigningPair) {
	let keys = generate_signing_key(crypto, SignAlg::CURRENT)
		.await
		.unwrap();
	let mut entry = passkey(id);
	entry.chain_signing_key = keys.public.clone();
	(entry, keys)
}

fn signer(id: u8, keys: &SigningPair) -> ChainSigner {
	ChainSigner::new(vec![id; 16], keys.public.alg(), keys.private.clone())
}

/// A new chain with passkey 1, the step it returned, and passkey 1's keys.
async fn one_passkey_chain(
	crypto: &TestCrypto,
) -> (Chain, PackedStep, SigningPair) {
	let (first, keys) = passkey_with_keys(crypto, 1).await;
	let (chain, packed, _) =
		create_chain(crypto, first, signer(1, &keys)).await.unwrap();
	(chain, packed, keys)
}

/// A one-passkey chain and the parsed step adding passkey 2 to it.
async fn adding_step(
	crypto: &TestCrypto,
) -> (Chain, ParsedStep, SigningPair, SigningPair) {
	let (chain, _, first_keys) = one_passkey_chain(crypto).await;
	let (second, second_keys) = passkey_with_keys(crypto, 2).await;
	let (packed, record) = create_next_step_adding_passkey(
		crypto,
		&chain,
		second,
		signer(1, &first_keys),
		signer(2, &second_keys),
	)
	.await
	.unwrap();
	let mut records = chain.passkey_records().clone();
	records.push(record);
	(
		chain,
		ParsedStep::parse(packed, &records).unwrap(),
		first_keys,
		second_keys,
	)
}

/// A chain with passkeys 1 and 2, and passkey 1's keys.
async fn two_passkey_chain(crypto: &TestCrypto) -> (Chain, SigningPair) {
	let (mut chain, step, first_keys, _) = adding_step(crypto).await;
	let records = PasskeyRecords::from(step.passkey_records.clone());
	chain.append(crypto, step.packed, records).await.unwrap();
	(chain, first_keys)
}

/// A two-passkey chain and the parsed step where passkey 1 removes passkey 2.
async fn removing_step(
	crypto: &TestCrypto,
) -> (Chain, ParsedStep, SigningPair) {
	let (chain, first_keys) = two_passkey_chain(crypto).await;
	let packed = create_next_step_removing_passkey(
		crypto,
		&chain,
		&[2; 16],
		signer(1, &first_keys),
	)
	.await
	.unwrap();
	let parsed = ParsedStep::parse(packed, chain.passkey_records()).unwrap();
	(chain, parsed, first_keys)
}

fn credential_ids(step: &ParsedStep) -> Vec<Vec<u8>> {
	step.passkeys().map(|p| p.credential_id.clone()).collect()
}

/// The kid of each signature, in order.
fn signer_ids(step: &ParsedStep) -> Vec<Vec<u8>> {
	step
		.sign
		.signatures
		.iter()
		.map(|s| s.protected.header.key_id.clone())
		.collect()
}

async fn verifies(
	crypto: &TestCrypto,
	keys: &SigningPair,
	step: &ParsedStep,
	signature: usize,
) -> bool {
	verify_sign_signature(
		crypto,
		&step.sign,
		&step.sign.signatures[signature],
		&keys.public,
	)
	.await
	.is_ok()
}

/// A passkey with a real chain signing key pair, for building chains by hand.
struct Member {
	entry: Passkey,
	keys: SigningPair,
}

impl Member {
	fn entry(&self) -> Passkey {
		self.entry.clone()
	}

	/// This member's record. Encoding is deterministic, so it's the same
	/// record every time.
	fn record(&self) -> PasskeyRecord {
		PasskeyRecord::new(self.entry()).unwrap()
	}

	fn id(&self) -> Vec<u8> {
		self.entry.credential_id.clone()
	}

	fn chain_signer(&self) -> ChainSigner {
		ChainSigner::new(
			self.id(),
			self.keys.public.alg(),
			self.keys.private.clone(),
		)
	}

	/// This member's keys and entry, listed under another credential ID.
	fn posing_as(&self, id: Vec<u8>) -> Member {
		Member {
			entry: Passkey {
				credential_id: id,
				..self.entry()
			},
			keys: copy_keys(&self.keys),
		}
	}
}

async fn member(crypto: &TestCrypto, id: u8) -> Member {
	let (entry, keys) = passkey_with_keys(crypto, id).await;
	Member { entry, keys }
}

/// `KeyPair` isn't `Clone`.
fn copy_keys(keys: &SigningPair) -> SigningPair {
	KeyPair {
		public: keys.public.clone(),
		private: keys.private.clone(),
	}
}

async fn chain_started_by(crypto: &TestCrypto, id: u8) -> (Chain, Member) {
	let first = member(crypto, id).await;
	let (chain, _, _) = create_chain(crypto, first.entry(), first.chain_signer())
		.await
		.unwrap();
	(chain, first)
}

/// Any step, valid or not, the way a malicious backend could make one.
async fn raw_step(
	crypto: &TestCrypto,
	prev: Option<Hash>,
	listed: &[&Member],
	signed_by: &[&Member],
) -> PackedStep {
	let body = StepBody {
		prev,
		passkey_records: hashes(listed),
	};
	let signers: Vec<ChainSigner> =
		signed_by.iter().map(|m| m.chain_signer()).collect();
	build_step(crypto, &body, &signers).await.unwrap()
}

/// The hashes of each member's record, as a step body lists them.
fn hashes(listed: &[&Member]) -> Vec<Hash> {
	listed.iter().map(|m| m.record().hash().clone()).collect()
}

/// Each member's record, as the backend would hand them out.
fn records(members: &[&Member]) -> PasskeyRecords {
	PasskeyRecords::from(members.iter().map(|m| m.record()).collect::<Vec<_>>())
}

/// Like `records`, for an owned list of members.
fn all_records(members: &[Member]) -> PasskeyRecords {
	records(&members.iter().collect::<Vec<_>>())
}

/// The proposal's example: A starts, B joins, C joins, B is removed. Comes
/// with the records of A, B and C.
async fn proposal_example(
	crypto: &TestCrypto,
) -> (Vec<PackedStep>, PasskeyRecords, Member, Member, Member) {
	let a = member(crypto, 1).await;
	let b = member(crypto, 2).await;
	let c = member(crypto, 3).await;
	let s1 = raw_step(crypto, None, &[&a], &[&a]).await;
	let s2 = raw_step(crypto, Some(hash(&s1)), &[&a, &b], &[&a, &b]).await;
	let s3 = raw_step(crypto, Some(hash(&s2)), &[&a, &b, &c], &[&b, &c]).await;
	let s4 = raw_step(crypto, Some(hash(&s3)), &[&a, &c], &[&c]).await;
	let records = records(&[&a, &b, &c]);
	(vec![s1, s2, s3, s4], records, a, b, c)
}

/// A starts the chain, then each link adds one passkey, signed by A and the
/// new passkey, with `prev` hashed by that link's algorithm.
async fn mixed_chain(
	crypto: &TestCrypto,
	links: &[fn(&[u8]) -> Hash],
) -> (Vec<PackedStep>, Vec<Member>) {
	let mut members = vec![member(crypto, 1).await];
	let mut steps =
		vec![raw_step(crypto, None, &[&members[0]], &[&members[0]]).await];

	for (i, link) in links.iter().enumerate() {
		members.push(member(crypto, i as u8 + 2).await);
		let listed: Vec<&Member> = members.iter().collect();
		let new = members.last().unwrap();
		let prev = link(&hash_input(steps.last().unwrap()));
		steps
			.push(raw_step(crypto, Some(prev), &listed, &[&members[0], new]).await);
	}

	(steps, members)
}

/// Links switching back and forth: SHA-512, SHA-384, SHA-512, SHA-384.
fn alternating() -> Vec<fn(&[u8]) -> Hash> {
	vec![Hash::sha512, Hash::sha384, Hash::sha512, Hash::sha384]
}

fn member_ids(members: &[Member]) -> Vec<Vec<u8>> {
	members.iter().map(|m| m.id()).collect()
}

/// Trusted setup: parses steps into a chain without checking them.
fn chain_from(steps: Vec<PackedStep>, records: PasskeyRecords) -> Chain {
	Chain {
		steps: steps
			.into_iter()
			.map(|s| ParsedStep::parse(s, &records).unwrap())
			.collect(),
		passkey_records: records,
		..Default::default()
	}
}

fn hash(step: &PackedStep) -> Hash {
	Hash::sha512(&hash_input(step))
}

/// What a step's hash covers, built by hand so the tests pin it: the CBOR
/// array of the protected header bytes and the body.
fn hash_input(step: &PackedStep) -> Vec<u8> {
	let sign = CoseSign::from_tagged_slice(&step.bytes).unwrap();
	pack(&Value::Array(vec![
		Value::Bytes(sign.protected.original_data.unwrap()),
		Value::Bytes(sign.payload.unwrap()),
	]))
}

fn last_hash(chain: &Chain) -> Option<Hash> {
	chain.steps.last().map(|s| s.hash)
}

/// A `prev` that doesn't point at any real step.
fn sample_prev() -> Hash {
	Hash::sha512(b"sample prev")
}

fn trusted_ids(chain: &Chain) -> Vec<Vec<u8>> {
	credential_ids(chain.steps.last().unwrap())
}

/// A real passkey made with `Passkey::new` from the fixed test inputs, with
/// its signer and ECDH private key.
async fn new_passkey(crypto: &TestCrypto) -> (Passkey, ChainSigner, Vec<u8>) {
	let (passkey, unlocked) = Passkey::new(
		crypto,
		CREDENTIAL_ID.to_vec(),
		PRF_INPUT.to_vec(),
		&PRF_OUTPUT,
	)
	.await
	.unwrap();
	(passkey, unlocked.signer, unlocked.recipient_private_key)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
	haystack.windows(needle.len()).any(|w| w == needle)
}

/// A real passkey made with `Passkey::new`, with its unlocked keys.
async fn new_unlocked(crypto: &TestCrypto) -> (Passkey, Unlocked) {
	Passkey::new(
		crypto,
		CREDENTIAL_ID.to_vec(),
		PRF_INPUT.to_vec(),
		&PRF_OUTPUT,
	)
	.await
	.unwrap()
}

/// Encrypts `PLAINTEXT` for each passkey under its kid, the way writers do.
async fn encrypt_for(
	crypto: &TestCrypto,
	recipients: &[(&[u8], &Passkey)],
) -> Vec<u8> {
	let recipients: Vec<Recipient> = recipients
		.iter()
		.map(|&(kid, passkey)| Recipient {
			kid,
			key: &passkey.recipient_key,
		})
		.collect();
	encrypt(
		crypto,
		EncryptAlg::CURRENT,
		Typ::EncryptedV1,
		&recipients,
		PLAINTEXT,
		AAD,
	)
	.await
	.unwrap()
}

/// The proposal's example loaded as C, with `forged` steps from a stranger at the end.
async fn loaded_with_forged_steps(
	crypto: &TestCrypto,
	forged: usize,
) -> (Chain, Member, Member) {
	let (mut steps, mut records, a, _, c) = proposal_example(crypto).await;
	let stranger = member(crypto, 9).await;
	records.push(stranger.record());
	for _ in 0..forged {
		let prev = Some(hash(steps.last().unwrap()));
		steps
			.push(raw_step(crypto, prev, &[&a, &c, &stranger], &[&stranger]).await);
	}
	let chain = load_chain(crypto, steps, records, &c.id(), &c.keys.public, None)
		.await
		.unwrap();
	(chain, a, c)
}

/// A valid next step on `chain`'s last good step: C removes A.
async fn removing_a(
	crypto: &TestCrypto,
	chain: &Chain,
	c: &Member,
) -> PackedStep {
	raw_step(crypto, Some(chain.head_hash().unwrap()), &[c], &[c]).await
}

/// The error code of a result that should have failed.
fn code<T>(result: Result<T, Error>) -> &'static str {
	match result {
		Ok(_) => panic!("expected an error"),
		Err(error) => error.code(),
	}
}

/// Like `member(id)`, but made with `Passkey::new`, so it unlocks with `PRF_OUTPUT`.
async fn real_member(crypto: &TestCrypto, id: u8) -> Member {
	let (entry, unlocked) =
		Passkey::new(crypto, vec![id; 16], PRF_INPUT.to_vec(), &PRF_OUTPUT)
			.await
			.unwrap();
	let keys = KeyPair {
		private: unlocked.signer.key.clone(),
		public: entry.chain_signing_key.clone(),
	};
	Member { entry, keys }
}

/// Like `StepBody`, with an extra field.
#[derive(Serialize)]
struct StepBodyWith {
	version: u8,
	prev: Option<Hash>,
	passkey_records: Vec<Hash>,
}

/// Like `StepBody`, but `prev` can be any CBOR value.
#[derive(Serialize)]
struct RawPrevStepBody {
	prev: Value,
	passkey_records: Vec<Hash>,
}

/// A step with the right typ and any body, properly signed by `signed_by`.
async fn signed_body(
	crypto: &TestCrypto,
	body: Vec<u8>,
	signed_by: &[&Member],
) -> PackedStep {
	signed_with_protected(crypto, step_protected(), body, signed_by).await
}

/// Like `raw_step`, but with `typ` as the typ (or none), properly signed by
/// `signed_by`, so only the typ check can stop it.
async fn step_with_typ(
	crypto: &TestCrypto,
	typ: Option<Value>,
	prev: Option<Hash>,
	listed: &[&Member],
	signed_by: &[&Member],
) -> PackedStep {
	let mut protected = HeaderBuilder::new();
	if let Some(typ) = typ {
		protected = protected.value(TYP, typ);
	}
	let body = pack(&StepBody {
		prev,
		passkey_records: hashes(listed),
	});
	signed_with_protected(crypto, protected.build(), body, signed_by).await
}

/// A `COSE_Sign` with whatever protected header it's given, each signature
/// made the way `build_step` makes them.
async fn signed_with_protected(
	crypto: &TestCrypto,
	protected: Header,
	body: Vec<u8>,
	signed_by: &[&Member],
) -> PackedStep {
	let mut sign = CoseSignBuilder::new()
		.protected(protected)
		.payload(body)
		.build();
	for m in signed_by {
		let alg = m.keys.public.alg();
		let mut signature = CoseSignatureBuilder::new()
			.protected(
				HeaderBuilder::new()
					.algorithm(alg.to_iana())
					.key_id(m.id())
					.build(),
			)
			.build();
		let tbs = sign.tbs_data(&[], &signature);
		signature.signature =
			crypto.sign(alg, &m.keys.private, &tbs).await.unwrap();
		sign.signatures.push(signature);
	}
	PackedStep {
		bytes: sign.to_tagged_vec().unwrap(),
	}
}

/// Why a loaded chain stopped accepting steps, as an error code.
fn rejection_code(chain: &Chain) -> Option<&'static str> {
	match chain.check_writable() {
		Err(Error::StepsRejected { reason, .. }) => Some(reason.code()),
		_ => None,
	}
}

/// (credential ID, PRF input) pairs, sorted, so the order doesn't matter.
fn prf_inputs(found: &[UnverifiedPasskey]) -> Vec<(Vec<u8>, Vec<u8>)> {
	let mut pairs: Vec<_> = found
		.iter()
		.map(|p| (p.credential_id.clone(), p.prf_input.clone()))
		.collect();
	pairs.sort();
	pairs
}

fn ids(found: &[UnverifiedPasskey]) -> Vec<Vec<u8>> {
	let mut ids: Vec<_> = found.iter().map(|p| p.credential_id.clone()).collect();
	ids.sort();
	ids
}

/// `member`'s record with an extra field, as a newer version might write it.
fn with_unknown_field(member: &Member) -> PasskeyRecord {
	let Value::Map(mut fields) = cbor_value(&member.record().to_bytes()) else {
		panic!("a record is a CBOR map");
	};
	fields.push((Value::Text("added_later".into()), Value::from(1)));
	PasskeyRecord::from_bytes(&pack(&Value::Map(fields))).unwrap()
}

/// A chain where A started, and B joined in the second step.
async fn a_and_b(crypto: &TestCrypto) -> (Chain, Member, Member) {
	let a = member(crypto, 1).await;
	let b = member(crypto, 2).await;
	let s1 = raw_step(crypto, None, &[&a], &[&a]).await;
	let s2 = raw_step(crypto, Some(hash(&s1)), &[&a, &b], &[&a, &b]).await;
	(chain_from(vec![s1, s2], records(&[&a, &b])), a, b)
}

/// A next step on `chain` listing A's record and `b_record` for B.
async fn listing_b_as(
	crypto: &TestCrypto,
	chain: &Chain,
	a: &Member,
	b_record: &PasskeyRecord,
	signers: &[ChainSigner],
) -> PackedStep {
	let body = StepBody {
		prev: last_hash(chain),
		passkey_records: vec![a.record().hash().clone(), b_record.hash().clone()],
	};
	build_step(crypto, &body, signers).await.unwrap()
}
