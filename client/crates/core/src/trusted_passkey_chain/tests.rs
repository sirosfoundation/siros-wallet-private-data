use ciborium::value::Value;
use serde::Serialize;

use super::chain::*;
use super::passkey::*;
use super::resources::Error;
use super::step::*;
use super::unlocked::Unlocked;
use crate::deps::crypto::{Crypto, RawKeyPair};
use crate::deps::test_crypto::TestCrypto;
use crate::encryption::wrap_key;
use crate::hash::Hash;
use crate::resources::CoreError;

/// =======================================================================
/// Since we have a bunch of test helpers that are shared in this module,
/// we keep all tests in this single file rather than keeping them
/// in the implementation files.
/// =======================================================================

mod create_chain {
	use super::*;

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
			assert_eq!(chain.steps[0].packed.body, packed.body);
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
			let step = &chain.steps[0];
			let mut tampered = step.packed.body.clone();
			tampered[0] ^= 1;
			let sig = &step.packed.signatures[0].sig;
			let labelled = [SIGN_STEP_LABEL, &tampered].concat();
			assert!(!crypto.verify(&keys.public, &labelled, sig).await.unwrap());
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
		let parsed = ParsedStep::parse(packed_sample()).unwrap();
		assert_eq!(parsed.body.prev, Some(sample_prev()));
		assert_eq!(credential_ids(&parsed), vec![vec![1; 16], vec![2; 16]]);
		assert_eq!(parsed.body.passkeys[1].ecdh_public_key, vec![2; 65]);
	}

	#[test]
	fn hashes_the_packed_body() {
		let packed = packed_sample();
		let expected = Hash::sha512(&packed.body);

		let parsed = ParsedStep::parse(packed).unwrap();

		assert_eq!(parsed.hash, expected);
	}

	#[test]
	fn keeps_the_packed_step() {
		let packed = packed_sample();
		let body = packed.body.clone();

		let parsed = ParsedStep::parse(packed).unwrap();

		assert_eq!(parsed.packed.body, body);
		assert_eq!(signer_ids(&parsed), vec![vec![1; 16], vec![2; 16]]);
	}

	#[test]
	fn rejects_garbage() {
		let garbage = PackedStep {
			body: b"nope".to_vec(),
			signatures: vec![],
		};
		assert_eq!(code(ParsedStep::parse(garbage)), "invalid_step");
	}
}

mod packed_step_from_bytes {
	use super::*;

	#[test]
	fn reads_the_body() {
		let sample = packed_sample();
		let packed = PackedStep::from_bytes(&pack(&sample)).unwrap();
		assert_eq!(packed.body, sample.body);
	}

	#[test]
	fn reads_the_signatures() {
		let packed = PackedStep::from_bytes(&pack(&packed_sample())).unwrap();
		assert_eq!(packed.signatures.len(), 2);
		assert_eq!(packed.signatures[1].credential_id, vec![2; 16]);
		assert_eq!(packed.signatures[1].sig, vec![2; 64]);
	}

	#[test]
	fn rejects_garbage() {
		assert_eq!(code(PackedStep::from_bytes(b"nope")), "invalid_step");
	}
}

mod packed_step_to_bytes {
	use super::*;

	#[test]
	fn writes_plain_cbor() {
		let sample = packed_sample();
		assert_eq!(sample.to_bytes().unwrap(), pack(&sample));
	}

	#[test]
	fn round_trips_through_from_bytes() {
		let sample = packed_sample();
		let packed = PackedStep::from_bytes(&sample.to_bytes().unwrap()).unwrap();
		assert_eq!(packed.body, sample.body);
		assert_eq!(packed.signatures.len(), sample.signatures.len());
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
			let step = create_next_step_adding_passkey(
				&crypto,
				&chain,
				b.entry(),
				a.chain_signer(),
				b.chain_signer(),
			)
			.await
			.unwrap();

			chain.append(&crypto, step).await.unwrap();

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
			let mut chain = chain_from(vec![s1, s2]);
			let step = create_next_step_removing_passkey(
				&crypto,
				&chain,
				&b.id(),
				a.chain_signer(),
			)
			.await
			.unwrap();

			chain.append(&crypto, step).await.unwrap();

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
			let mut chain = chain_from(vec![s1.clone()]);
			let s2 =
				raw_step(&crypto, Some(Hash::sha384(&s1.body)), &[&a, &b], &[&a, &b])
					.await;

			chain.append(&crypto, s2).await.unwrap();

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

			assert_eq!(code(chain.append(&crypto, step).await), "invalid_step");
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
				version: 1,
				prev: sha256,
				passkeys: vec![a.entry(), b.entry()],
			});
			let step = signed_body(&crypto, body, &[&a, &b]).await;

			assert_eq!(code(chain.append(&crypto, step).await), "invalid_step");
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

			assert_eq!(code(chain.append(&crypto, step).await), "invalid_step");
		});
	}

	#[test]
	fn rejects_a_step_without_prev() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let step = raw_step(&crypto, None, &[&a, &b], &[&a, &b]).await;

			assert_eq!(code(chain.append(&crypto, step).await), "invalid_step");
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

			assert_eq!(code(chain.append(&crypto, step).await), "invalid_step");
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

			assert_eq!(code(chain.append(&crypto, step).await), "invalid_step");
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
			let step = PackedStep {
				body: pack(&StepBody {
					version: 1,
					prev,
					passkeys: vec![a.entry(), b.entry(), stranger.entry()],
				}),
				signatures: honest.signatures,
			};

			assert_eq!(code(chain.append(&crypto, step).await), "invalid_step");
		});
	}

	#[test]
	fn rejects_a_signature_made_with_the_wrong_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let stranger = member(&crypto, 9).await;
			let posing_as_a = ChainSigner::new(a.id(), stranger.keys.private.clone());
			let body = StepBody {
				version: 1,
				prev: last_hash(&chain),
				passkeys: vec![a.entry(), stranger.entry()],
			};
			let step =
				build_step(&crypto, &body, &[posing_as_a, stranger.chain_signer()])
					.await
					.unwrap();

			assert_eq!(code(chain.append(&crypto, step).await), "invalid_step");
		});
	}

	#[test]
	fn rejects_a_step_with_no_passkeys() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let step = raw_step(&crypto, last_hash(&chain), &[], &[&a]).await;

			assert_eq!(code(chain.append(&crypto, step).await), "invalid_step");
		});
	}

	#[test]
	fn rejects_a_step_listing_a_passkey_twice() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let step = raw_step(&crypto, last_hash(&chain), &[&a, &a], &[&a]).await;

			assert_eq!(code(chain.append(&crypto, step).await), "invalid_step");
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
			let mut chain = chain_from(vec![s1, s2, s3]);
			let prev = last_hash(&chain);
			let step = raw_step(&crypto, prev, &[&a, &b], &[&b]).await;

			assert_eq!(code(chain.append(&crypto, step).await), "invalid_step");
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
			let mut chain = chain_from(vec![s1, s2]);
			let replaced_b = stranger.posing_as(b.id());
			let prev = last_hash(&chain);
			let step = raw_step(&crypto, prev, &[&a, &replaced_b], &[&a]).await;

			assert_eq!(code(chain.append(&crypto, step).await), "invalid_step");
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
			let mut chain = chain_from(vec![s1, s2]);
			let replaced_b = stranger.posing_as(b.id());
			let prev = last_hash(&chain);
			let step =
				raw_step(&crypto, prev, &[&a, &replaced_b], &[&a, &replaced_b]).await;

			assert_eq!(code(chain.append(&crypto, step).await), "invalid_step");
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

			let _ = chain.append(&crypto, step).await;

			assert_eq!(chain.steps.len(), 1);
			assert_eq!(last_hash(&chain), before);
		});
	}
}

mod load_chain {
	use super::*;

	#[test]
	fn starts_at_the_step_my_passkey_signed_when_joining() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, _, c) = proposal_example(&crypto).await;

			let chain = load_chain(&crypto, steps, &c.id(), &c.keys.public, None)
				.await
				.unwrap();

			assert!(!chain.steps.is_empty());
		});
	}

	#[test]
	fn trusts_the_passkeys_in_the_last_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, a, _, c) = proposal_example(&crypto).await;

			let chain = load_chain(&crypto, steps, &c.id(), &c.keys.public, None)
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

			let result =
				load_chain(&crypto, vec![s1, s2], &c.id(), &c.keys.public, None).await;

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

			let result =
				load_chain(&crypto, vec![s1], &c.id(), &c.keys.public, None).await;

			assert_eq!(code(result), "invalid_step");
		});
	}

	#[test]
	fn rejects_a_removed_passkey_skipping_its_removal() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, a, b, c) = proposal_example(&crypto).await;
			let stranger = member(&crypto, 9).await;
			let prev = Some(hash(&steps[3]));
			let forged =
				raw_step(&crypto, prev, &[&a, &b, &c, &stranger], &[&b, &stranger])
					.await;
			steps.push(forged);

			let chain = load_chain(&crypto, steps, &c.id(), &c.keys.public, None)
				.await
				.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
		});
	}

	#[test]
	fn stops_at_a_step_that_doesnt_link_to_the_one_before() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, a, b, c) = proposal_example(&crypto).await;
			steps.truncate(3);
			let prev = Some(hash(&steps[1]));
			let skipping = raw_step(&crypto, prev, &[&a, &c], &[&c]).await;
			steps.push(skipping);

			let chain = load_chain(&crypto, steps, &c.id(), &c.keys.public, None)
				.await
				.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), b.id(), c.id()]);
		});
	}

	#[test]
	fn accepts_a_chain_that_extends_the_step_i_verified_before() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, a, _, c) = proposal_example(&crypto).await;
			let remembered = Some(hash(&steps[2]));

			let chain =
				load_chain(&crypto, steps, &c.id(), &c.keys.public, remembered)
					.await
					.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
		});
	}

	#[test]
	fn accepts_a_chain_ending_at_the_step_i_verified_before() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, a, _, c) = proposal_example(&crypto).await;
			let remembered = Some(hash(&steps[3]));

			let chain =
				load_chain(&crypto, steps, &c.id(), &c.keys.public, remembered)
					.await
					.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
		});
	}

	#[test]
	fn rejects_a_chain_missing_the_step_i_verified_before() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, _, _, c) = proposal_example(&crypto).await;
			let remembered = Some(hash(&steps[3]));
			steps.truncate(3);

			let result =
				load_chain(&crypto, steps, &c.id(), &c.keys.public, remembered).await;

			assert_eq!(code(result), "rollback_detected");
		});
	}

	#[test]
	fn accepts_a_remembered_sha384_hash() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, a, _, c) = proposal_example(&crypto).await;
			let remembered = Some(Hash::sha384(&steps[2].body));

			let chain =
				load_chain(&crypto, steps, &c.id(), &c.keys.public, remembered)
					.await
					.unwrap();

			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
		});
	}

	#[test]
	fn rejects_a_passkey_that_was_removed() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, b, _) = proposal_example(&crypto).await;

			let result =
				load_chain(&crypto, steps, &b.id(), &b.keys.public, None).await;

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
			let (steps, a, _, c) = proposal_example(&crypto).await;
			let loaded =
				load_chain(&crypto, steps.clone(), &c.id(), &c.keys.public, None)
					.await
					.unwrap();
			let remembered = last_hash(&loaded).unwrap();

			let reloaded = reload_chain(&crypto, steps, &c.id(), remembered)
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
			let (steps, a, _, c) = proposal_example(&crypto).await;
			let step_2 = hash(&steps[1]);

			let chain = reload_chain(&crypto, steps, &c.id(), step_2).await.unwrap();

			assert_eq!(chain.steps.len(), 4);
			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
			assert_eq!(chain.rejected_steps(), 0);
		});
	}

	#[test]
	fn accepts_a_remembered_sha384_hash() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, a, _, c) = proposal_example(&crypto).await;
			let step_2 = Hash::sha384(&steps[1].body);

			let chain = reload_chain(&crypto, steps, &c.id(), step_2).await.unwrap();

			assert_eq!(chain.steps.len(), 4);
			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
		});
	}

	#[test]
	fn fails_if_the_remembered_step_is_missing() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, _, c) = proposal_example(&crypto).await;
			let step_4 = hash(&steps[3]);

			let result =
				reload_chain(&crypto, steps[..3].to_vec(), &c.id(), step_4).await;

			assert_eq!(code(result), "rollback_detected");
		});
	}

	#[test]
	fn rejects_a_forged_step_after_the_remembered_one() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, a, _, c) = proposal_example(&crypto).await;
			let step_4 = hash(&steps[3]);
			let stranger = member(&crypto, 9).await;
			steps.push(
				raw_step(&crypto, Some(step_4), &[&a, &c, &stranger], &[&stranger])
					.await,
			);

			let chain = reload_chain(&crypto, steps, &c.id(), step_4).await.unwrap();

			assert_eq!(chain.rejected_steps(), 1);
			assert_eq!(trusted_ids(&chain), vec![a.id(), c.id()]);
			assert_eq!(code(chain.check_writable()), "steps_rejected");
		});
	}

	#[test]
	fn fails_if_my_passkey_was_removed_after_the_remembered_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, b, _) = proposal_example(&crypto).await;
			let step_3 = hash(&steps[2]);

			let result = reload_chain(&crypto, steps, &b.id(), step_3).await;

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

			let chain = load_chain(&crypto, steps, &a.id(), &a.keys.public, None)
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
			let mut chain = load_chain(&crypto, steps, &a.id(), &a.keys.public, None)
				.await
				.unwrap();
			let new = member(&crypto, 9).await;

			let step = create_next_step_adding_passkey(
				&crypto,
				&chain,
				new.entry(),
				a.chain_signer(),
				new.chain_signer(),
			)
			.await
			.unwrap();
			chain.append(&crypto, step).await.unwrap();

			let loaded = load_chain(
				&crypto,
				chain.packed_steps(),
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
				Some(Hash::new(&loaded.steps[4].packed.body))
			);
		});
	}

	#[test]
	fn reloads_from_any_step_remembered_with_either_algorithm() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, members) = mixed_chain(&crypto, &alternating()).await;
			let a = &members[0];

			for step in &steps {
				for remembered in [Hash::sha384(&step.body), Hash::sha512(&step.body)] {
					let chain = reload_chain(&crypto, steps.clone(), &a.id(), remembered)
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
				Some(Hash::sha384(&steps[1].body)),
				&[&members[0], &members[1], &members[2], &stranger],
				&[&members[0], &stranger],
			)
			.await;
			steps.push(skipping);

			let chain = load_chain(&crypto, steps, &a.id(), &a.keys.public, None)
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

			assert!(chain.append(&crypto, step).await.is_ok());
		});
	}

	#[test]
	fn blocks_appending() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, _, c) = loaded_with_forged_steps(&crypto, 1).await;
			let step = removing_a(&crypto, &chain, &c).await;

			assert_eq!(code(chain.append(&crypto, step).await), "steps_rejected");
			assert_eq!(chain.steps.len(), 4);
		});
	}
}

mod chain_trusted_passkeys {
	use super::*;

	#[test]
	fn lists_the_passkeys_in_the_last_step() {
		pollster::block_on(async {
			let (steps, a, _, c) = proposal_example(&crypto()).await;
			let chain = chain_from(steps);

			let ids: Vec<Vec<u8>> = chain
				.trusted_passkeys()
				.unwrap()
				.iter()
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
			let (steps, _, _, _) = proposal_example(&crypto()).await;
			let expected = hash(&steps[3]);
			let chain = chain_from(steps);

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
			let (steps, _, _, _) = proposal_example(&crypto()).await;
			let bodies: Vec<Vec<u8>> = steps.iter().map(|s| s.body.clone()).collect();
			let chain = chain_from(steps);

			let packed: Vec<Vec<u8>> = chain
				.packed_steps()
				.iter()
				.map(|s| s.body.clone())
				.collect();

			assert_eq!(packed, bodies);
		});
	}

	#[test]
	fn can_be_loaded_again() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, _, c) = proposal_example(&crypto).await;
			let first = load_chain(&crypto, steps, &c.id(), &c.keys.public, None)
				.await
				.unwrap();
			let head = first.head_hash().unwrap();

			let second = load_chain(
				&crypto,
				first.packed_steps(),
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

mod chain_signer_sign_step {
	use super::*;

	#[test]
	fn signs_the_step_with_the_step_label_in_front() {
		pollster::block_on(async {
			let crypto = crypto();
			let c = member(&crypto, 3).await;

			let sig = c.chain_signer().sign_step(&crypto, b"step").await.unwrap();

			let labelled = [SIGN_STEP_LABEL, b"step"].concat();
			assert!(
				crypto
					.verify(&c.keys.public, &labelled, &sig)
					.await
					.unwrap()
			);
			assert!(!crypto.verify(&c.keys.public, b"step", &sig).await.unwrap());
		});
	}
}

mod chain_signer_sign_permit {
	use super::*;

	#[test]
	fn signs_the_permit_with_the_permit_label_in_front() {
		pollster::block_on(async {
			let crypto = crypto();
			let c = member(&crypto, 3).await;

			let sig = c
				.chain_signer()
				.sign_permit(&crypto, b"permit")
				.await
				.unwrap();

			let labelled = [SIGN_PERMIT_LABEL, b"permit"].concat();
			assert!(
				crypto
					.verify(&c.keys.public, &labelled, &sig)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn a_permit_signature_is_not_a_step_signature() {
		pollster::block_on(async {
			let crypto = crypto();
			let c = member(&crypto, 3).await;

			let sig = c
				.chain_signer()
				.sign_permit(&crypto, b"bytes")
				.await
				.unwrap();

			let as_step = [SIGN_STEP_LABEL, b"bytes"].concat();
			assert!(!crypto.verify(&c.keys.public, &as_step, &sig).await.unwrap());
		});
	}
}

mod passkey_new {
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

			let sig = signer.sign_step(&crypto, b"data").await.unwrap();

			assert_eq!(signer.id, CREDENTIAL_ID.to_vec());
			let labelled = [SIGN_STEP_LABEL, b"data"].concat();
			assert!(
				crypto
					.verify(&passkey.chain_signing_public_key, &labelled, &sig)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn ecdh_key_matches_the_listed_public_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, _, ecdh_private) = new_passkey(&crypto).await;
			let other = crypto.ecdh_generate().await.unwrap();

			let mine = crypto.ecdh(&ecdh_private, &other.public).await.unwrap();
			let theirs = crypto
				.ecdh(&other.private, &passkey.ecdh_public_key)
				.await
				.unwrap();

			assert_eq!(mine, theirs);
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
				.hkdf(&PRF_OUTPUT, &passkey.hkdf_input, HKDF_INFO)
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
	use super::*;

	#[test]
	fn returns_the_keys_from_new() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, signer, ecdh_private) = new_passkey(&crypto).await;

			let unlocked = passkey.unlock(&crypto, &PRF_OUTPUT).await.unwrap();

			assert_eq!(unlocked.signer.id, signer.id);
			assert_eq!(unlocked.signer.key, signer.key);
			assert_eq!(unlocked.ecdh_private_key, ecdh_private);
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
					.ecdh_private_key_encrypted
					.clone(),
				ecdh_private_key_encrypted: passkey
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
			let other = crypto.sign_generate().await.unwrap();
			let swapped = Passkey {
				chain_signing_public_key: other.public,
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
			let other = crypto.ecdh_generate().await.unwrap();
			let swapped = Passkey {
				ecdh_public_key: other.public,
				..passkey
			};

			let result = swapped.unlock(&crypto, &PRF_OUTPUT).await;
			assert_eq!(code(result), "unlock_failed");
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

			let (passkey, unlocked) =
				unlock_passkey(&crypto, &[s1, s2], &b.id(), &PRF_OUTPUT)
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

			let result = unlock_passkey(&crypto, &[s1], &a.id(), &[6; 32]).await;

			assert_eq!(code(result), "unlock_failed");
		});
	}

	#[test]
	fn fails_if_my_passkey_isnt_listed() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = real_member(&crypto, 1).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;

			let result = unlock_passkey(&crypto, &[s1], &[7; 16], &PRF_OUTPUT).await;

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

			let (_, unlocked) =
				unlock_passkey(&crypto, &[s1, s2], &c.id(), &PRF_OUTPUT)
					.await
					.unwrap();

			assert_eq!(unlocked.signer.key, c.keys.private);
		});
	}
}

mod unlocked_unwrap_key {
	use super::*;

	#[test]
	fn unwraps_a_key_wrapped_for_the_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, unlocked) = new_unlocked(&crypto).await;
			let (ephemeral, wrapped) =
				wrap_for(&crypto, &passkey.ecdh_public_key, &CONTENT_KEY).await;

			let key = unlocked
				.unwrap_key(&crypto, &ephemeral, &wrapped)
				.await
				.unwrap();

			assert_eq!(key, CONTENT_KEY);
		});
	}

	#[test]
	fn unwraps_after_a_passkey_login() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, _) = new_unlocked(&crypto).await;
			let (ephemeral, wrapped) =
				wrap_for(&crypto, &passkey.ecdh_public_key, &CONTENT_KEY).await;

			let unlocked = passkey.unlock(&crypto, &PRF_OUTPUT).await.unwrap();
			let key = unlocked
				.unwrap_key(&crypto, &ephemeral, &wrapped)
				.await
				.unwrap();

			assert_eq!(key, CONTENT_KEY);
		});
	}

	#[test]
	fn unwraps_with_the_key_listed_in_the_chain() {
		// Writers find the recipient's public key in the chain's last step.
		pollster::block_on(async {
			let crypto = crypto();
			let a = real_member(&crypto, 1).await;
			let b = real_member(&crypto, 2).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;
			let s2 = raw_step(&crypto, Some(hash(&s1)), &[&a, &b], &[&a, &b]).await;
			let (_, unlocked) =
				unlock_passkey(&crypto, &[s1, s2], &b.id(), &PRF_OUTPUT)
					.await
					.unwrap();
			let (ephemeral, wrapped) =
				wrap_for(&crypto, &b.entry.ecdh_public_key, &CONTENT_KEY).await;

			let key = unlocked
				.unwrap_key(&crypto, &ephemeral, &wrapped)
				.await
				.unwrap();

			assert_eq!(key, CONTENT_KEY);
		});
	}

	#[test]
	fn refuses_a_key_wrapped_for_another_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (_, unlocked) = new_unlocked(&crypto).await;
			let (other, _) = new_unlocked(&crypto).await;
			let (ephemeral, wrapped) =
				wrap_for(&crypto, &other.ecdh_public_key, &CONTENT_KEY).await;

			let result = unlocked.unwrap_key(&crypto, &ephemeral, &wrapped).await;

			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn refuses_the_wrong_ephemeral_public_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, unlocked) = new_unlocked(&crypto).await;
			let (_, wrapped) =
				wrap_for(&crypto, &passkey.ecdh_public_key, &CONTENT_KEY).await;
			let (other_ephemeral, _) =
				wrap_for(&crypto, &passkey.ecdh_public_key, &CONTENT_KEY).await;

			let result = unlocked
				.unwrap_key(&crypto, &other_ephemeral, &wrapped)
				.await;

			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn refuses_an_ephemeral_public_key_that_is_not_a_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, unlocked) = new_unlocked(&crypto).await;
			let (_, wrapped) =
				wrap_for(&crypto, &passkey.ecdh_public_key, &CONTENT_KEY).await;

			for ephemeral in
				[vec![], vec![4; 65], [[4].as_slice(), &[0; 64]].concat()]
			{
				let result = unlocked.unwrap_key(&crypto, &ephemeral, &wrapped).await;
				assert_eq!(code(result), "invalid_input");
			}
		});
	}

	#[test]
	fn refuses_every_changed_byte_of_the_wrapped_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, unlocked) = new_unlocked(&crypto).await;
			let (ephemeral, wrapped) =
				wrap_for(&crypto, &passkey.ecdh_public_key, &CONTENT_KEY).await;

			for index in 0..wrapped.len() {
				let mut changed = wrapped.clone();
				changed[index] ^= 1;
				let result = unlocked.unwrap_key(&crypto, &ephemeral, &changed).await;
				assert_eq!(code(result), "invalid_input", "byte {index}");
			}
		});
	}

	#[test]
	fn refuses_a_wrapped_key_of_the_wrong_length() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, unlocked) = new_unlocked(&crypto).await;
			let (ephemeral, wrapped) =
				wrap_for(&crypto, &passkey.ecdh_public_key, &CONTENT_KEY).await;

			for length in [0, 32, 39] {
				let result = unlocked
					.unwrap_key(&crypto, &ephemeral, &wrapped[..length])
					.await;
				assert_eq!(code(result), "invalid_input", "{length} bytes");
			}
			let longer = [wrapped.as_slice(), &[0; 8]].concat();
			let result = unlocked.unwrap_key(&crypto, &ephemeral, &longer).await;
			assert_eq!(code(result), "invalid_input");
		});
	}
}

mod step_version {
	use super::*;

	#[test]
	fn a_new_chains_first_step_is_version_1() {
		pollster::block_on(async {
			let (_, packed, _) = one_passkey_chain(&crypto()).await;

			assert_eq!(version_in(&packed), Some(version(1)));
		});
	}

	#[test]
	fn a_step_adding_a_passkey_is_version_1() {
		pollster::block_on(async {
			let (_, step, _, _) = adding_step(&crypto()).await;

			assert_eq!(version_in(&step.packed), Some(version(1)));
		});
	}

	#[test]
	fn a_step_removing_a_passkey_is_version_1() {
		pollster::block_on(async {
			let (_, step, _) = removing_step(&crypto()).await;

			assert_eq!(version_in(&step.packed), Some(version(1)));
		});
	}

	#[test]
	fn the_version_is_in_the_signed_and_hashed_bytes() {
		// Signatures and the hash cover exactly `body`, so a version found in
		// those bytes can't be changed without breaking both.
		pollster::block_on(async {
			let crypto = crypto();
			let (_, step, first_keys, _) = adding_step(&crypto).await;

			assert_eq!(version_in(&step.packed), Some(version(1)));
			assert!(verifies(&crypto, &first_keys, &step, 0).await);
			assert_eq!(step.hash, hash(&step.packed));
		});
	}

	#[test]
	fn append_rejects_a_correctly_signed_step_with_an_unknown_version() {
		pollster::block_on(async {
			let crypto = crypto();
			for unknown in [0, 2, 255] {
				let (mut chain, a) = chain_started_by(&crypto, 1).await;
				let step =
					versioned_step(&crypto, &chain, &a, Some(version(unknown))).await;

				let result = chain.append(&crypto, step).await;

				assert_eq!(code(result), "unsupported_version", "version {unknown}");
				assert_eq!(chain.steps.len(), 1);
			}
		});
	}

	#[test]
	fn append_rejects_a_correctly_signed_step_without_a_version() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let step = versioned_step(&crypto, &chain, &a, None).await;

			let result = chain.append(&crypto, step).await;

			assert_eq!(code(result), "unsupported_version");
			assert_eq!(chain.steps.len(), 1);
		});
	}

	#[test]
	fn append_rejects_a_version_that_is_not_a_number() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let step =
				versioned_step(&crypto, &chain, &a, Some(Value::Text("1".into())))
					.await;

			let result = chain.append(&crypto, step).await;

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
			let (mut steps, a, _, c) = proposal_example(&crypto).await;
			let newer =
				versioned_raw_step(&crypto, Some(hash(&steps[3])), &[&a, &c], &[&c], 2)
					.await;
			steps.push(newer);

			let chain = load_chain(&crypto, steps, &c.id(), &c.keys.public, None)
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
		// there's nothing to fall back to.
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let first = versioned_raw_step(&crypto, None, &[&a], &[&a], 2).await;

			let result =
				load_chain(&crypto, vec![first], &a.id(), &a.keys.public, None).await;

			assert_eq!(code(result), "unsupported_version");
		});
	}

	#[test]
	fn reload_keeps_reading_up_to_a_step_from_a_newer_version() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, a, _, c) = proposal_example(&crypto).await;
			let step_4 = hash(&steps[3]);
			steps.push(
				versioned_raw_step(&crypto, Some(step_4), &[&a, &c], &[&c], 2).await,
			);

			let chain = reload_chain(&crypto, steps, &c.id(), step_4).await.unwrap();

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
		assert!(super::unverified_passkeys(&[]).is_empty());
	}

	#[test]
	fn lists_the_first_steps_passkey_with_its_prf_input() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let s1 = raw_step(&crypto, None, &[&a], &[&a]).await;

			let found = super::unverified_passkeys(&[s1]);

			assert_eq!(prf_inputs(&found), vec![(a.id(), vec![1; 32])]);
		});
	}

	#[test]
	fn matches_what_a_real_passkey_was_made_with() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, signer, _) = new_passkey(&crypto).await;
			let (_, packed) = create_chain(&crypto, passkey, signer).await.unwrap();

			let found = super::unverified_passkeys(&[packed]);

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
			let (steps, a, b, c) = proposal_example(&crypto).await;

			let found = super::unverified_passkeys(&steps);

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
			let (steps, _, b, _) = proposal_example(&crypto).await;

			let found = super::unverified_passkeys(&steps);

			assert!(found.iter().any(|p| p.credential_id == b.id()));
		});
	}

	#[test]
	fn still_lists_my_passkey_when_a_forged_last_step_leaves_it_out() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut steps, a, _, c) = proposal_example(&crypto).await;
			let stranger = member(&crypto, 9).await;
			let prev = Some(hash(steps.last().unwrap()));
			steps.push(raw_step(&crypto, prev, &[&stranger], &[&stranger]).await);

			let found = super::unverified_passkeys(&steps);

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
				body: b"not a step body".to_vec(),
				signatures: vec![],
			};

			let found = super::unverified_passkeys(&[s1, garbage]);

			assert_eq!(prf_inputs(&found), vec![(a.id(), vec![1; 32])]);
		});
	}

	#[test]
	fn is_empty_when_no_step_can_be_read() {
		let garbage = PackedStep {
			body: b"not a step body".to_vec(),
			signatures: vec![],
		};

		assert!(super::unverified_passkeys(&[garbage]).is_empty());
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

			let found = super::unverified_passkeys(&[s1, s2]);

			assert_eq!(prf_inputs(&found), vec![(a.id(), vec![7; 32])]);
		});
	}

	#[test]
	fn doesnt_check_signatures() {
		// Nothing is verified: the result is only for choosing what to prompt.
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let unsigned = PackedStep {
				body: pack(&StepBody {
					version: 1,
					prev: None,
					passkeys: vec![a.entry()],
				}),
				signatures: vec![],
			};

			let found = super::unverified_passkeys(&[unsigned]);

			assert_eq!(ids(&found), vec![a.id()]);
		});
	}
}

// ==================================================================
// Helpers
// ==================================================================

const CREDENTIAL_ID: [u8; 16] = [1; 16];
const PRF_INPUT: [u8; 32] = [4; 32];
const PRF_OUTPUT: [u8; 32] = [5; 32];
const CONTENT_KEY: [u8; 32] = [8; 32];

fn crypto() -> TestCrypto {
	TestCrypto::new(&[0; 32])
}

fn pack<T: Serialize>(value: &T) -> Vec<u8> {
	let mut bytes = Vec::new();
	ciborium::into_writer(value, &mut bytes).unwrap();
	bytes
}

fn step_body() -> StepBody {
	StepBody {
		version: 1,
		prev: Some(sample_prev()),
		passkeys: vec![passkey(1), passkey(2)],
	}
}

/// `step_body()` packed, with fake signatures from passkeys 1 and 2.
fn packed_sample() -> PackedStep {
	PackedStep {
		body: pack(&step_body()),
		signatures: vec![signature(1), signature(2)],
	}
}

/// Every byte field is filled with `id`, so passkeys are easy to tell apart.
fn passkey(id: u8) -> Passkey {
	Passkey {
		credential_id: vec![id; 16],
		prf_input: vec![id; 32],
		hkdf_input: vec![id; 32],
		chain_signing_public_key: vec![id; 65],
		chain_signing_private_key_encrypted: vec![id; 60],
		ecdh_public_key: vec![id; 65],
		ecdh_private_key_encrypted: vec![id; 60],
	}
}

fn signature(id: u8) -> Signature {
	Signature {
		credential_id: vec![id; 16],
		sig: vec![id; 64],
	}
}

/// Like `passkey(id)`, but with a real signing key pair.
async fn passkey_with_keys(crypto: &TestCrypto, id: u8) -> (Passkey, RawKeyPair) {
	let keys = crypto.sign_generate().await.unwrap();
	let mut entry = passkey(id);
	entry.chain_signing_public_key = keys.public.clone();
	(entry, keys)
}

fn signer(id: u8, keys: &RawKeyPair) -> ChainSigner {
	ChainSigner::new(vec![id; 16], keys.private.clone())
}

/// A new chain with passkey 1, the step it returned, and passkey 1's keys.
async fn one_passkey_chain(
	crypto: &TestCrypto,
) -> (Chain, PackedStep, RawKeyPair) {
	let (first, keys) = passkey_with_keys(crypto, 1).await;
	let (chain, packed) =
		create_chain(crypto, first, signer(1, &keys)).await.unwrap();
	(chain, packed, keys)
}

/// A one-passkey chain and the parsed step adding passkey 2 to it.
async fn adding_step(
	crypto: &TestCrypto,
) -> (Chain, ParsedStep, RawKeyPair, RawKeyPair) {
	let (chain, _, first_keys) = one_passkey_chain(crypto).await;
	let (second, second_keys) = passkey_with_keys(crypto, 2).await;
	let packed = create_next_step_adding_passkey(
		crypto,
		&chain,
		second,
		signer(1, &first_keys),
		signer(2, &second_keys),
	)
	.await
	.unwrap();
	(
		chain,
		ParsedStep::parse(packed).unwrap(),
		first_keys,
		second_keys,
	)
}

/// A chain with passkeys 1 and 2, and passkey 1's keys.
async fn two_passkey_chain(crypto: &TestCrypto) -> (Chain, RawKeyPair) {
	let (mut chain, step, first_keys, _) = adding_step(crypto).await;
	chain.append(crypto, step.packed).await.unwrap();
	(chain, first_keys)
}

/// A two-passkey chain and the parsed step where passkey 1 removes passkey 2.
async fn removing_step(crypto: &TestCrypto) -> (Chain, ParsedStep, RawKeyPair) {
	let (chain, first_keys) = two_passkey_chain(crypto).await;
	let packed = create_next_step_removing_passkey(
		crypto,
		&chain,
		&[2; 16],
		signer(1, &first_keys),
	)
	.await
	.unwrap();
	(chain, ParsedStep::parse(packed).unwrap(), first_keys)
}

fn credential_ids(step: &ParsedStep) -> Vec<Vec<u8>> {
	step
		.body
		.passkeys
		.iter()
		.map(|p| p.credential_id.clone())
		.collect()
}

fn signer_ids(step: &ParsedStep) -> Vec<Vec<u8>> {
	step
		.packed
		.signatures
		.iter()
		.map(|s| s.credential_id.clone())
		.collect()
}

async fn verifies(
	crypto: &TestCrypto,
	keys: &RawKeyPair,
	step: &ParsedStep,
	signature: usize,
) -> bool {
	let sig = &step.packed.signatures[signature].sig;
	let labelled = [SIGN_STEP_LABEL, &step.packed.body].concat();
	crypto.verify(&keys.public, &labelled, sig).await.unwrap()
}

/// A passkey with real signing keys, for building chains by hand.
/// `keys` is the chain signing key pair, `data_keys` the data signing one.
struct Member {
	entry: Passkey,
	keys: RawKeyPair,
}

impl Member {
	fn entry(&self) -> Passkey {
		self.entry.clone()
	}

	fn id(&self) -> Vec<u8> {
		self.entry.credential_id.clone()
	}

	fn chain_signer(&self) -> ChainSigner {
		ChainSigner::new(self.id(), self.keys.private.clone())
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

fn copy_keys(keys: &RawKeyPair) -> RawKeyPair {
	RawKeyPair {
		private: keys.private.clone(),
		public: keys.public.clone(),
	}
}

async fn chain_started_by(crypto: &TestCrypto, id: u8) -> (Chain, Member) {
	let first = member(crypto, id).await;
	let (chain, _) = create_chain(crypto, first.entry(), first.chain_signer())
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
		version: 1,
		prev,
		passkeys: listed.iter().map(|m| m.entry()).collect(),
	};
	let signers: Vec<ChainSigner> =
		signed_by.iter().map(|m| m.chain_signer()).collect();
	build_step(crypto, &body, &signers).await.unwrap()
}

/// The proposal's example: A starts, B joins, C joins, B is removed.
async fn proposal_example(
	crypto: &TestCrypto,
) -> (Vec<PackedStep>, Member, Member, Member) {
	let a = member(crypto, 1).await;
	let b = member(crypto, 2).await;
	let c = member(crypto, 3).await;
	let s1 = raw_step(crypto, None, &[&a], &[&a]).await;
	let s2 = raw_step(crypto, Some(hash(&s1)), &[&a, &b], &[&a, &b]).await;
	let s3 = raw_step(crypto, Some(hash(&s2)), &[&a, &b, &c], &[&b, &c]).await;
	let s4 = raw_step(crypto, Some(hash(&s3)), &[&a, &c], &[&c]).await;
	(vec![s1, s2, s3, s4], a, b, c)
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
		let prev = link(&steps.last().unwrap().body);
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
fn chain_from(steps: Vec<PackedStep>) -> Chain {
	Chain {
		steps: steps
			.into_iter()
			.map(|s| ParsedStep::parse(s).unwrap())
			.collect(),
		..Default::default()
	}
}

fn hash(step: &PackedStep) -> Hash {
	Hash::sha512(&step.body)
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
	(passkey, unlocked.signer, unlocked.ecdh_private_key)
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

/// Wraps `key` for `recipient` the way wallet-frontend does: with a fresh
/// throwaway key pair. Returns its public half and the wrapped key.
async fn wrap_for(
	crypto: &TestCrypto,
	recipient: &[u8],
	key: &[u8],
) -> (Vec<u8>, Vec<u8>) {
	let ephemeral = crypto.ecdh_generate().await.unwrap();
	let wrapped = wrap_key(crypto, recipient, &ephemeral.private, key)
		.await
		.unwrap();
	(ephemeral.public, wrapped)
}

/// The proposal's example loaded as C, with `forged` steps from a stranger at the end.
async fn loaded_with_forged_steps(
	crypto: &TestCrypto,
	forged: usize,
) -> (Chain, Member, Member) {
	let (mut steps, a, _, c) = proposal_example(crypto).await;
	let stranger = member(crypto, 9).await;
	for _ in 0..forged {
		let prev = Some(hash(steps.last().unwrap()));
		steps
			.push(raw_step(crypto, prev, &[&a, &c, &stranger], &[&stranger]).await);
	}
	let chain = load_chain(crypto, steps, &c.id(), &c.keys.public, None)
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
	let keys = RawKeyPair {
		private: unlocked.signer.key.clone(),
		public: entry.chain_signing_public_key.clone(),
	};
	Member { entry, keys }
}

fn version(n: u64) -> Value {
	Value::Integer(n.into())
}

/// The `version` field as written in the step's body bytes, if there is one.
fn version_in(step: &PackedStep) -> Option<Value> {
	let body: Value = ciborium::from_reader(step.body.as_slice()).unwrap();
	let Value::Map(fields) = body else {
		panic!("step body isn't a CBOR map");
	};
	fields
		.into_iter()
		.find(|(key, _)| matches!(key, Value::Text(name) if name == "version"))
		.map(|(_, value)| value)
}

/// Like `StepBody`, but the version can be anything, or missing.
#[derive(Serialize)]
struct RawStepBody {
	#[serde(skip_serializing_if = "Option::is_none")]
	version: Option<Value>,
	prev: Option<Hash>,
	passkeys: Vec<Passkey>,
}

/// Like `StepBody`, but `prev` can be any CBOR value.
#[derive(Serialize)]
struct RawPrevStepBody {
	version: u8,
	prev: Value,
	passkeys: Vec<Passkey>,
}

/// A step that would be accepted on `chain` if it weren't for its version: it
/// links to the last step, and `by` and a new passkey both sign it.
async fn versioned_step(
	crypto: &TestCrypto,
	chain: &Chain,
	by: &Member,
	version: Option<Value>,
) -> PackedStep {
	let new = member(crypto, 2).await;
	let body = pack(&RawStepBody {
		version,
		prev: last_hash(chain),
		passkeys: vec![by.entry(), new.entry()],
	});
	signed_body(crypto, body, &[by, &new]).await
}

/// `raw_step` with another version number.
async fn versioned_raw_step(
	crypto: &TestCrypto,
	prev: Option<Hash>,
	listed: &[&Member],
	signed_by: &[&Member],
	n: u64,
) -> PackedStep {
	let body = pack(&RawStepBody {
		version: Some(version(n)),
		prev,
		passkeys: listed.iter().map(|m| m.entry()).collect(),
	});
	signed_body(crypto, body, signed_by).await
}

async fn signed_body(
	crypto: &TestCrypto,
	body: Vec<u8>,
	signed_by: &[&Member],
) -> PackedStep {
	let mut signatures = Vec::new();
	for m in signed_by {
		signatures.push(Signature {
			credential_id: m.id(),
			sig: m.chain_signer().sign_step(crypto, &body).await.unwrap(),
		});
	}
	PackedStep { body, signatures }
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
