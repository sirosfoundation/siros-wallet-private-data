use serde::Serialize;
use sha2::{Digest, Sha256};

use super::chain::*;
use super::passkey::*;
use super::resources::Error;
use super::step::*;
use crate::deps::crypto::{Crypto, KeyPair};
use crate::deps::test_crypto::TestCrypto;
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
		assert_eq!(parsed.body.prev, Some([7; 32]));
		assert_eq!(credential_ids(&parsed), vec![vec![1; 16], vec![2; 16]]);
		assert_eq!(parsed.body.passkeys[1].ecdh_public_key, vec![2; 65]);
	}

	#[test]
	fn hashes_the_packed_body() {
		let packed = packed_sample();
		let expected: [u8; 32] = Sha256::digest(&packed.body).into();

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
	fn rejects_a_step_that_doesnt_link_to_the_last_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let (mut chain, a) = chain_started_by(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let step = raw_step(&crypto, Some([0; 32]), &[&a, &b], &[&a, &b]).await;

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

mod chain_sign {
	use super::*;

	#[test]
	fn signs_under_the_last_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, _, c) = proposal_example(&crypto).await;
			let step_4 = hash(&steps[3]);
			let chain = chain_from(steps);

			let signed = chain
				.sign(&crypto, &c.data_signer(), b"wallet")
				.await
				.unwrap();

			assert_eq!(signed.step_hash, step_4);
			assert_eq!(signed.credential_id, c.id());
			assert!(
				chain
					.verify(
						&crypto,
						b"wallet",
						&signed.signature,
						&signed.credential_id,
						&signed.step_hash
					)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn refuses_a_passkey_that_is_no_longer_trusted() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, b, _) = proposal_example(&crypto).await;
			let chain = chain_from(steps);

			let result = chain.sign(&crypto, &b.data_signer(), b"wallet").await;
			assert_eq!(code(result), "passkey_not_trusted");
		});
	}

	#[test]
	fn refuses_when_steps_were_rejected() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, _, c) = loaded_with_forged_steps(&crypto, 1).await;

			let result = chain.sign(&crypto, &c.data_signer(), b"wallet").await;
			assert_eq!(code(result), "steps_rejected");
		});
	}
}

mod chain_verify {
	use super::*;

	#[test]
	fn accepts_a_signature_from_a_trusted_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, _, c) = proposal_example(&crypto).await;
			let step_4 = hash(&steps[3]);
			let chain = chain_from(steps);
			let sig = sign_under(&crypto, &c, &step_4, b"wallet").await;

			assert!(
				chain
					.verify(&crypto, b"wallet", &sig, &c.id(), &step_4)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn accepts_a_removed_passkeys_signature_under_a_step_it_was_in() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, b, _) = proposal_example(&crypto).await;
			let step_2 = hash(&steps[1]);
			let chain = chain_from(steps);
			let sig = sign_under(&crypto, &b, &step_2, b"wallet").await;

			assert!(
				chain
					.verify(&crypto, b"wallet", &sig, &b.id(), &step_2)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn rejects_a_removed_passkeys_signature_under_a_later_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, b, _) = proposal_example(&crypto).await;
			let step_4 = hash(&steps[3]);
			let chain = chain_from(steps);
			let sig = sign_under(&crypto, &b, &step_4, b"wallet").await;

			assert!(
				!chain
					.verify(&crypto, b"wallet", &sig, &b.id(), &step_4)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn rejects_a_signer_named_under_a_step_before_it_joined() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, _, c) = proposal_example(&crypto).await;
			let step_2 = hash(&steps[1]);
			let chain = chain_from(steps);
			let sig = sign_under(&crypto, &c, &step_2, b"wallet").await;

			assert!(
				!chain
					.verify(&crypto, b"wallet", &sig, &c.id(), &step_2)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn rejects_a_signature_moved_to_another_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, a, _, _) = proposal_example(&crypto).await;
			let step_2 = hash(&steps[1]);
			let step_4 = hash(&steps[3]);
			let chain = chain_from(steps);
			let sig = sign_under(&crypto, &a, &step_2, b"wallet").await;

			assert!(
				!chain
					.verify(&crypto, b"wallet", &sig, &a.id(), &step_4)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn rejects_a_step_that_is_not_in_the_chain() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, _, c) = proposal_example(&crypto).await;
			let chain = chain_from(steps);
			let unknown = [0; 32];
			let sig = sign_under(&crypto, &c, &unknown, b"wallet").await;

			assert!(
				!chain
					.verify(&crypto, b"wallet", &sig, &c.id(), &unknown)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn rejects_a_signature_from_an_unknown_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, _, _) = proposal_example(&crypto).await;
			let step_4 = hash(&steps[3]);
			let stranger = member(&crypto, 9).await;
			let chain = chain_from(steps);
			let sig = sign_under(&crypto, &stranger, &step_4, b"wallet").await;

			assert!(
				!chain
					.verify(&crypto, b"wallet", &sig, &stranger.id(), &step_4)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn rejects_a_signature_claimed_by_another_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, a, _, c) = proposal_example(&crypto).await;
			let step_4 = hash(&steps[3]);
			let chain = chain_from(steps);
			let sig = sign_under(&crypto, &c, &step_4, b"wallet").await;

			assert!(
				!chain
					.verify(&crypto, b"wallet", &sig, &a.id(), &step_4)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn rejects_a_signature_over_different_data() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, _, c) = proposal_example(&crypto).await;
			let step_4 = hash(&steps[3]);
			let chain = chain_from(steps);
			let sig = sign_under(&crypto, &c, &step_4, b"wallet").await;

			assert!(
				!chain
					.verify(&crypto, b"forged", &sig, &c.id(), &step_4)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn rejects_a_signature_without_the_label() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, _, c) = proposal_example(&crypto).await;
			let step_4 = hash(&steps[3]);
			let chain = chain_from(steps);
			let unlabelled = [&step_4[..], b"wallet"].concat();
			let sig = crypto
				.sign(&c.data_keys.private, &unlabelled)
				.await
				.unwrap();

			assert!(
				!chain
					.verify(&crypto, b"wallet", &sig, &c.id(), &step_4)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn rejects_a_signature_made_with_the_chain_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, _, c) = proposal_example(&crypto).await;
			let step_4 = hash(&steps[3]);
			let chain = chain_from(steps);
			let labelled = [SIGN_DATA_LABEL, &step_4[..], b"wallet"].concat();
			let sig = crypto.sign(&c.keys.private, &labelled).await.unwrap();

			assert!(
				!chain
					.verify(&crypto, b"wallet", &sig, &c.id(), &step_4)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn rejects_a_step_signature_reused_as_a_data_signature() {
		pollster::block_on(async {
			let crypto = crypto();
			let (steps, _, _, c) = proposal_example(&crypto).await;
			let last = steps[3].clone();
			let step_4 = hash(&last);
			let chain = chain_from(steps);

			// Step 4 is signed by C alone.
			let sig = &last.signatures[0].sig;

			assert!(
				!chain
					.verify(&crypto, &last.body, sig, &c.id(), &step_4)
					.await
					.unwrap()
			);
		});
	}
}

mod data_signer_sign {
	use super::*;

	#[test]
	fn signs_the_data_with_the_label_in_front() {
		pollster::block_on(async {
			let crypto = crypto();
			let c = member(&crypto, 3).await;

			let sig = c.data_signer().sign(&crypto, b"wallet").await.unwrap();

			let labelled = [SIGN_DATA_LABEL, b"wallet"].concat();
			assert!(
				crypto
					.verify(&c.data_keys.public, &labelled, &sig)
					.await
					.unwrap()
			);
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
			let (passkey, signers, _) = new_passkey(&crypto).await;

			let sig = signers.chain().sign_step(&crypto, b"data").await.unwrap();

			assert_eq!(signers.chain().id, CREDENTIAL_ID.to_vec());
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
	fn data_signing_key_matches_the_listed_public_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, signers, _) = new_passkey(&crypto).await;

			let sig = crypto.sign(&signers.data().key, b"data").await.unwrap();

			assert_eq!(signers.data().id, CREDENTIAL_ID.to_vec());
			assert!(
				crypto
					.verify(&passkey.data_signing_public_key, b"data", &sig)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn uses_different_chain_and_data_keys() {
		pollster::block_on(async {
			let (passkey, signers, _) = new_passkey(&crypto()).await;

			assert_ne!(signers.chain().key, signers.data().key);
			assert_ne!(
				passkey.chain_signing_public_key,
				passkey.data_signing_public_key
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
			let (passkey, signers, ecdh_private) = new_passkey(&crypto()).await;
			let packed = pack(&passkey);

			assert!(!contains(&packed, &signers.chain().key));
			assert!(!contains(&packed, &signers.data().key));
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
			let (passkey, signers, ecdh_private) = new_passkey(&crypto).await;

			let (unlocked, unlocked_ecdh) =
				passkey.unlock(&crypto, &PRF_OUTPUT).await.unwrap();

			assert_eq!(unlocked.chain().id, signers.chain().id);
			assert_eq!(unlocked.chain().key, signers.chain().key);
			assert_eq!(unlocked.data().id, signers.data().id);
			assert_eq!(unlocked.data().key, signers.data().key);
			assert_eq!(unlocked_ecdh, ecdh_private);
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
	fn fails_if_the_chain_and_data_keys_are_swapped() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, _, _) = new_passkey(&crypto).await;
			let swapped = Passkey {
				chain_signing_private_key_encrypted: passkey
					.data_signing_private_key_encrypted
					.clone(),
				data_signing_private_key_encrypted: passkey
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
	fn fails_if_the_listed_data_signing_key_is_swapped() {
		pollster::block_on(async {
			let crypto = crypto();
			let (passkey, _, _) = new_passkey(&crypto).await;
			let other = crypto.sign_generate().await.unwrap();
			let swapped = Passkey {
				data_signing_public_key: other.public,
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

			let (passkey, signers, _) =
				unlock_passkey(&crypto, &[s1, s2], &b.id(), &PRF_OUTPUT)
					.await
					.unwrap();

			assert_eq!(passkey.credential_id, b.id());
			assert_eq!(signers.chain().key, b.keys.private);
			assert_eq!(signers.data().key, b.data_keys.private);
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

			let (_, signers, _) =
				unlock_passkey(&crypto, &[s1, s2], &c.id(), &PRF_OUTPUT)
					.await
					.unwrap();

			assert_eq!(signers.chain().key, c.keys.private);
			assert_eq!(signers.data().key, c.data_keys.private);
		});
	}
}

// ==================================================================
// Helpers
// ==================================================================

const CREDENTIAL_ID: [u8; 16] = [1; 16];
const PRF_INPUT: [u8; 32] = [4; 32];
const PRF_OUTPUT: [u8; 32] = [5; 32];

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
		prev: Some([7; 32]),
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
		data_signing_public_key: vec![id; 65],
		data_signing_private_key_encrypted: vec![id; 60],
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
async fn passkey_with_keys(crypto: &TestCrypto, id: u8) -> (Passkey, KeyPair) {
	let keys = crypto.sign_generate().await.unwrap();
	let mut entry = passkey(id);
	entry.chain_signing_public_key = keys.public.clone();
	(entry, keys)
}

fn signer(id: u8, keys: &KeyPair) -> ChainSigner {
	ChainSigner::new(vec![id; 16], keys.private.clone())
}

/// A new chain with passkey 1, the step it returned, and passkey 1's keys.
async fn one_passkey_chain(
	crypto: &TestCrypto,
) -> (Chain, PackedStep, KeyPair) {
	let (first, keys) = passkey_with_keys(crypto, 1).await;
	let (chain, packed) =
		create_chain(crypto, first, signer(1, &keys)).await.unwrap();
	(chain, packed, keys)
}

/// A one-passkey chain and the parsed step adding passkey 2 to it.
async fn adding_step(
	crypto: &TestCrypto,
) -> (Chain, ParsedStep, KeyPair, KeyPair) {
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
async fn two_passkey_chain(crypto: &TestCrypto) -> (Chain, KeyPair) {
	let (mut chain, step, first_keys, _) = adding_step(crypto).await;
	chain.append(crypto, step.packed).await.unwrap();
	(chain, first_keys)
}

/// A two-passkey chain and the parsed step where passkey 1 removes passkey 2.
async fn removing_step(crypto: &TestCrypto) -> (Chain, ParsedStep, KeyPair) {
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
	keys: &KeyPair,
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
	keys: KeyPair,
	data_keys: KeyPair,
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

	fn data_signer(&self) -> DataSigner {
		DataSigner::new(self.id(), self.data_keys.private.clone())
	}

	/// This member's keys and entry, listed under another credential ID.
	fn posing_as(&self, id: Vec<u8>) -> Member {
		Member {
			entry: Passkey {
				credential_id: id,
				..self.entry()
			},
			keys: copy_keys(&self.keys),
			data_keys: copy_keys(&self.data_keys),
		}
	}
}

async fn member(crypto: &TestCrypto, id: u8) -> Member {
	let (mut entry, keys) = passkey_with_keys(crypto, id).await;
	let data_keys = crypto.sign_generate().await.unwrap();
	entry.data_signing_public_key = data_keys.public.clone();
	Member {
		entry,
		keys,
		data_keys,
	}
}

fn copy_keys(keys: &KeyPair) -> KeyPair {
	KeyPair {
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
	prev: Option<[u8; 32]>,
	listed: &[&Member],
	signed_by: &[&Member],
) -> PackedStep {
	let body = StepBody {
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

fn hash(step: &PackedStep) -> [u8; 32] {
	Sha256::digest(&step.body).into()
}

fn last_hash(chain: &Chain) -> Option<[u8; 32]> {
	chain.steps.last().map(|s| s.hash)
}

fn trusted_ids(chain: &Chain) -> Vec<Vec<u8>> {
	credential_ids(chain.steps.last().unwrap())
}

/// A real passkey made with `Passkey::new` from the fixed test inputs.
async fn new_passkey(
	crypto: &TestCrypto,
) -> (Passkey, PasskeySigners, Vec<u8>) {
	Passkey::new(
		crypto,
		CREDENTIAL_ID.to_vec(),
		PRF_INPUT.to_vec(),
		&PRF_OUTPUT,
	)
	.await
	.unwrap()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
	haystack.windows(needle.len()).any(|w| w == needle)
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

/// Signs `data` the way `Chain::sign` does, but under any step.
async fn sign_under(
	crypto: &TestCrypto,
	member: &Member,
	step: &[u8; 32],
	data: &[u8],
) -> Vec<u8> {
	let signed = [&step[..], data].concat();
	member.data_signer().sign(crypto, &signed).await.unwrap()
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
	let (entry, signers, _) =
		Passkey::new(crypto, vec![id; 16], PRF_INPUT.to_vec(), &PRF_OUTPUT)
			.await
			.unwrap();
	let keys = KeyPair {
		private: signers.chain().key.clone(),
		public: entry.chain_signing_public_key.clone(),
	};
	let data_keys = KeyPair {
		private: signers.data().key.clone(),
		public: entry.data_signing_public_key.clone(),
	};
	Member {
		entry,
		keys,
		data_keys,
	}
}
