use ciborium::value::Value;
use serde::{Deserialize, Serialize};

use super::Error;
use super::keys::Keys;
use super::permit::Permit;
use super::signature::{DataSignature, sign, verify};
use crate::deps::crypto::Crypto;
use crate::deps::test_clock::TestClock;
use crate::deps::test_crypto::TestCrypto;
use crate::encryption::wrap_key;
use crate::hash::Hash;
use crate::resources::CoreError;
use crate::session_keys::recipients::{
	WrappedKeys, wrap_key_for_account_recipients,
};
use crate::trusted_passkey_chain::{
	Chain, ChainSigner, Passkey, Unlocked, create_chain,
	create_next_step_adding_passkey, create_next_step_removing_passkey,
	load_chain, permit_signed_bytes, reload_chain,
};

const NOW: u64 = 1_800_000_000;
const VALID_FOR: u64 = 24 * 60 * 60;
const EXPIRES_AT: u64 = NOW + VALID_FOR;
const CONTENT_KEY: [u8; 32] = [5; 32];

mod session_keys_generate {
	use super::*;

	#[test]
	fn signing_private_key_matches_the_public_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();

			let sig = crypto
				.sign(keys.signing_private_key(), b"data")
				.await
				.unwrap();

			assert!(
				crypto
					.verify(keys.signing_public_key(), b"data", &sig)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn ecdh_private_key_matches_the_public_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let other = crypto.ecdh_generate().await.unwrap();

			let mine = crypto
				.ecdh(keys.ecdh_private_key(), &other.public)
				.await
				.unwrap();
			let theirs = crypto
				.ecdh(&other.private, keys.ecdh_public_key())
				.await
				.unwrap();

			assert_eq!(mine, theirs);
		});
	}

	#[test]
	fn makes_fresh_keys_each_time() {
		pollster::block_on(async {
			let crypto = crypto();
			let first = Keys::generate(&crypto).await.unwrap();
			let second = Keys::generate(&crypto).await.unwrap();

			assert_ne!(first.signing_private_key(), second.signing_private_key());
			assert_ne!(first.ecdh_private_key(), second.ecdh_private_key());
		});
	}

	#[test]
	fn uses_separate_signing_and_ecdh_keys() {
		pollster::block_on(async {
			let keys = Keys::generate(&crypto()).await.unwrap();

			assert_ne!(keys.signing_public_key(), keys.ecdh_public_key());
			assert_ne!(keys.signing_private_key(), keys.ecdh_private_key());
		});
	}
}

mod session_keys_to_bytes {
	use super::*;

	#[test]
	fn round_trips_through_from_bytes() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();

			let loaded = Keys::from_bytes(&crypto, &keys.to_bytes().unwrap())
				.await
				.unwrap();

			assert_eq!(loaded.signing_public_key(), keys.signing_public_key());
			assert_eq!(loaded.signing_private_key(), keys.signing_private_key());
			assert_eq!(loaded.ecdh_public_key(), keys.ecdh_public_key());
			assert_eq!(loaded.ecdh_private_key(), keys.ecdh_private_key());
		});
	}

	#[test]
	fn loaded_keys_still_sign_and_exchange() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let loaded = Keys::from_bytes(&crypto, &keys.to_bytes().unwrap())
				.await
				.unwrap();
			let other = crypto.ecdh_generate().await.unwrap();

			let sig = crypto
				.sign(loaded.signing_private_key(), b"data")
				.await
				.unwrap();
			let mine = crypto
				.ecdh(loaded.ecdh_private_key(), &other.public)
				.await
				.unwrap();
			let theirs = crypto
				.ecdh(&other.private, keys.ecdh_public_key())
				.await
				.unwrap();

			assert!(
				crypto
					.verify(keys.signing_public_key(), b"data", &sig)
					.await
					.unwrap()
			);
			assert_eq!(mine, theirs);
		});
	}

	#[test]
	fn writes_every_key_as_a_cbor_byte_string() {
		pollster::block_on(async {
			let keys = Keys::generate(&crypto()).await.unwrap();

			let value = cbor_value(&keys.to_bytes().unwrap());

			for name in [
				"signing_public_key",
				"signing_private_key",
				"ecdh_public_key",
				"ecdh_private_key",
			] {
				assert!(matches!(field(&value, name), Value::Bytes(_)), "{name}");
			}
		});
	}

	#[test]
	fn matches_the_test_helpers_wire_format() {
		pollster::block_on(async {
			let keys = Keys::generate(&crypto()).await.unwrap();
			let bytes = keys.to_bytes().unwrap();

			assert_eq!(pack(&unpack::<RawKeys>(&bytes)), bytes);
		});
	}
}

mod session_keys_from_bytes {
	use super::*;

	#[test]
	fn rejects_bytes_that_are_not_keys() {
		pollster::block_on(async {
			let result = Keys::from_bytes(&crypto(), b"not keys").await;

			assert_eq!(code(result), "invalid_keys");
		});
	}

	#[test]
	fn rejects_an_empty_input() {
		pollster::block_on(async {
			assert_eq!(code(Keys::from_bytes(&crypto(), &[]).await), "invalid_keys");
		});
	}

	#[test]
	fn rejects_truncated_keys() {
		pollster::block_on(async {
			let crypto = crypto();
			let bytes = Keys::generate(&crypto).await.unwrap().to_bytes().unwrap();

			let result = Keys::from_bytes(&crypto, &bytes[..bytes.len() - 1]).await;

			assert_eq!(code(result), "invalid_keys");
		});
	}

	#[test]
	fn rejects_a_permit_passed_as_keys() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;

			let result = Keys::from_bytes(&crypto, &permit.to_bytes().unwrap()).await;

			assert_eq!(code(result), "invalid_keys");
		});
	}

	#[test]
	fn rejects_a_missing_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();

			for name in [
				"signing_public_key",
				"signing_private_key",
				"ecdh_public_key",
				"ecdh_private_key",
			] {
				let Value::Map(mut entries) = cbor_value(&keys.to_bytes().unwrap())
				else {
					unreachable!()
				};
				entries.retain(|(key, _)| !matches!(key, Value::Text(t) if t == name));

				let result =
					Keys::from_bytes(&crypto, &pack(&Value::Map(entries))).await;

				assert_eq!(code(result), "invalid_keys", "{name}");
			}
		});
	}

	#[test]
	fn rejects_mismatched_keys() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let other = Keys::generate(&crypto).await.unwrap();
			let other = raw_keys(&other);

			let cases: Vec<(&str, Box<dyn Fn(&mut RawKeys) + '_>)> = vec![
				(
					"signing private key from another pair",
					Box::new(|k| {
						k.signing_private_key = other.signing_private_key.clone()
					}),
				),
				(
					"signing public key from another pair",
					Box::new(|k| k.signing_public_key = other.signing_public_key.clone()),
				),
				(
					"ecdh private key from another pair",
					Box::new(|k| k.ecdh_private_key = other.ecdh_private_key.clone()),
				),
				(
					"ecdh public key from another pair",
					Box::new(|k| k.ecdh_public_key = other.ecdh_public_key.clone()),
				),
				(
					"public keys swapped",
					Box::new(|k| {
						std::mem::swap(&mut k.signing_public_key, &mut k.ecdh_public_key)
					}),
				),
				(
					"private keys swapped",
					Box::new(|k| {
						std::mem::swap(&mut k.signing_private_key, &mut k.ecdh_private_key)
					}),
				),
			];

			for (name, change) in cases {
				let mut raw = raw_keys(&keys);
				change(&mut raw);

				let result = load_raw_keys(&crypto, &raw).await;

				assert_eq!(code(result), "invalid_keys", "{name}");
			}
		});
	}

	#[test]
	fn rejects_malformed_keys_as_invalid_not_internal() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let off_curve = [&[0x04][..], &[0x01; 64][..]].concat();

			let cases: Vec<(&str, Box<dyn Fn(&mut RawKeys) + '_>)> = vec![
				(
					"signing private key is garbage",
					Box::new(|k| k.signing_private_key = b"garbage".to_vec()),
				),
				(
					"signing private key is empty",
					Box::new(|k| k.signing_private_key = vec![]),
				),
				(
					"signing public key is garbage",
					Box::new(|k| k.signing_public_key = b"garbage".to_vec()),
				),
				(
					"signing public key is empty",
					Box::new(|k| k.signing_public_key = vec![]),
				),
				(
					"signing public key is off the curve",
					Box::new(|k| k.signing_public_key = off_curve.clone()),
				),
				(
					"ecdh private key is garbage",
					Box::new(|k| k.ecdh_private_key = b"garbage".to_vec()),
				),
				(
					"ecdh private key is empty",
					Box::new(|k| k.ecdh_private_key = vec![]),
				),
				(
					"ecdh public key is garbage",
					Box::new(|k| k.ecdh_public_key = b"garbage".to_vec()),
				),
				(
					"ecdh public key is empty",
					Box::new(|k| k.ecdh_public_key = vec![]),
				),
				(
					"ecdh public key is off the curve",
					Box::new(|k| k.ecdh_public_key = off_curve.clone()),
				),
			];

			for (name, change) in cases {
				let mut raw = raw_keys(&keys);
				change(&mut raw);

				let result = load_raw_keys(&crypto, &raw).await;

				assert_eq!(code(result), "invalid_keys", "{name}");
			}
		});
	}
}

mod session_permit_create {
	use super::*;

	#[test]
	fn holds_the_signer_and_the_session_public_keys() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();

			let permit = create(&crypto, &chain, &a, &keys).await.unwrap();

			let data = permit.data().unwrap();
			assert_eq!(data.credential_id(), &a.id());
			assert_eq!(data.signing_public_key(), keys.signing_public_key());
			assert_eq!(data.ecdh_public_key(), keys.ecdh_public_key());
			assert_eq!(data.expires_at(), EXPIRES_AT);
		});
	}

	#[test]
	fn expires_valid_for_seconds_after_the_clocks_time() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();

			let permit = Permit::create(
				&crypto,
				&TestClock(1_000),
				&chain,
				a.unlocked.signer(),
				&keys,
				60,
			)
			.await
			.unwrap();

			assert_eq!(permit.data().unwrap().expires_at(), 1_060);
		});
	}

	#[test]
	fn never_holds_the_session_private_keys() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();

			let bytes = create(&crypto, &chain, &a, &keys)
				.await
				.unwrap()
				.to_bytes()
				.unwrap();

			assert!(!contains(&bytes, keys.signing_private_key()));
			assert!(!contains(&bytes, keys.ecdh_private_key()));
		});
	}

	#[test]
	fn is_signed_by_the_chain_key_with_the_permit_label() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let raw = raw(&permit_by(&crypto, &chain, &a).await);

			let labelled = permit_signed_bytes(&raw.data);
			let chain_key = a.passkey.chain_signing_public_key();
			assert!(
				crypto
					.verify(chain_key, &labelled, &raw.signature)
					.await
					.unwrap()
			);
			assert!(
				!crypto
					.verify(chain_key, &raw.data, &raw.signature)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn fails_for_a_passkey_never_in_the_chain() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let stranger = member(&crypto, 9).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();

			let result = create(&crypto, &chain, &stranger, &keys).await;

			assert_eq!(code(result), "passkey_not_trusted");
		});
	}

	#[test]
	fn fails_for_a_removed_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			add(&crypto, &mut chain, &a, &b).await;
			remove(&crypto, &mut chain, &a, &b).await;
			let keys = Keys::generate(&crypto).await.unwrap();

			let result = create(&crypto, &chain, &b, &keys).await;

			assert_eq!(code(result), "passkey_not_trusted");
		});
	}

	#[test]
	fn fails_when_steps_were_rejected() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, a) = chain_with_a_rejected_step(&crypto).await;
			let keys = Keys::generate(&crypto).await.unwrap();

			let result = create(&crypto, &chain, &a, &keys).await;

			assert_eq!(code(result), "steps_rejected");
		});
	}

	#[test]
	fn fails_for_a_signer_with_the_wrong_key_under_a_trusted_id() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let wrong_key = crypto.sign_generate().await.unwrap();
			let posing_as_a = ChainSigner::new(a.id(), wrong_key.private);
			let keys = Keys::generate(&crypto).await.unwrap();

			let result = Permit::create(
				&crypto,
				&clock(),
				&chain,
				&posing_as_a,
				&keys,
				VALID_FOR,
			)
			.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}
}

mod session_permit_verify {
	use super::*;

	#[test]
	fn returns_the_data_for_a_permit_from_a_passkey_in_the_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let permit = create(&crypto, &chain, &a, &keys).await.unwrap();

			let data = permit
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await
				.unwrap();

			assert_eq!(data.credential_id(), &a.id());
			assert_eq!(data.signing_public_key(), keys.signing_public_key());
			assert_eq!(data.ecdh_public_key(), keys.ecdh_public_key());
			assert_eq!(data.expires_at(), EXPIRES_AT);
		});
	}

	#[test]
	fn accepts_every_step_the_passkey_is_in() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			let step_1 = chain.head_hash().unwrap();
			let permit = permit_by(&crypto, &chain, &a).await;
			add(&crypto, &mut chain, &a, &b).await;
			let step_2 = chain.head_hash().unwrap();

			assert!(permit.verify_self(&crypto, &chain, &step_1).await.is_ok());
			assert!(permit.verify_self(&crypto, &chain, &step_2).await.is_ok());
		});
	}

	#[test]
	fn accepts_a_removed_passkeys_permit_under_a_step_it_was_in() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			add(&crypto, &mut chain, &a, &b).await;
			let step_2 = chain.head_hash().unwrap();
			let permit = permit_by(&crypto, &chain, &b).await;
			remove(&crypto, &mut chain, &a, &b).await;

			assert!(permit.verify_self(&crypto, &chain, &step_2).await.is_ok());
		});
	}

	#[test]
	fn rejects_a_removed_passkeys_permit_under_a_later_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			add(&crypto, &mut chain, &a, &b).await;
			let permit = permit_by(&crypto, &chain, &b).await;
			remove(&crypto, &mut chain, &a, &b).await;
			let step_3 = chain.head_hash().unwrap();

			let result = permit.verify_self(&crypto, &chain, &step_3).await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn rejects_a_step_before_the_passkey_joined() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			let step_1 = chain.head_hash().unwrap();
			add(&crypto, &mut chain, &a, &b).await;
			let permit = permit_by(&crypto, &chain, &b).await;

			let result = permit.verify_self(&crypto, &chain, &step_1).await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn rejects_a_step_that_is_not_in_the_chain() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;

			let result = permit
				.verify_self(&crypto, &chain, &Hash::sha512(b"elsewhere"))
				.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn rejects_a_permit_from_another_chain() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let other_a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let other_chain = chain_started_by(&crypto, &other_a).await;
			let permit = permit_by(&crypto, &other_chain, &other_a).await;

			let result = permit
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn rejects_a_permit_signed_with_another_key_under_a_trusted_id() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let wrong_key = crypto.sign_generate().await.unwrap();
			let mut raw = raw(&permit_by(&crypto, &chain, &a).await);
			raw.signature = crypto
				.sign(&wrong_key.private, &permit_signed_bytes(&raw.data))
				.await
				.unwrap();

			let result = from_raw(&raw)
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn rejects_a_permit_claimed_by_another_trusted_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			add(&crypto, &mut chain, &a, &b).await;
			let permit = with_data(&permit_by(&crypto, &chain, &a).await, |d| {
				d.credential_id = b.id()
			});

			let result = permit
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn rejects_a_changed_signing_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let other = crypto.sign_generate().await.unwrap();
			let permit = with_data(&permit_by(&crypto, &chain, &a).await, |d| {
				d.signing_public_key = other.public
			});

			let result = permit
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn rejects_a_changed_ecdh_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let other = crypto.ecdh_generate().await.unwrap();
			let permit = with_data(&permit_by(&crypto, &chain, &a).await, |d| {
				d.ecdh_public_key = other.public
			});

			let result = permit
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn rejects_a_changed_expiry() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit =
				with_data(&permit_by(&crypto, &chain, &a).await, |d| d.expires_at += 1);

			let result = permit
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn rejects_a_changed_signature() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let mut raw = raw(&permit_by(&crypto, &chain, &a).await);
			let last = raw.signature.len() - 1;
			raw.signature[last] ^= 1;

			let result = from_raw(&raw)
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn rejects_a_missing_signature() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let mut raw = raw(&permit_by(&crypto, &chain, &a).await);
			raw.signature = vec![];

			let result = from_raw(&raw)
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn rejects_data_that_is_not_permit_data() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let mut raw = raw(&permit_by(&crypto, &chain, &a).await);
			raw.data = b"not permit data".to_vec();

			let result = from_raw(&raw)
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn does_not_check_expiry() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let expired = Permit::create(
				&crypto,
				&TestClock(0),
				&chain,
				a.unlocked.signer(),
				&keys,
				0,
			)
			.await
			.unwrap();

			let result = expired
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await;

			assert!(result.is_ok());
		});
	}
}

mod session_permit_hash {
	use super::*;

	#[test]
	fn is_the_sha512_of_the_permit_data() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;

			let expected = Hash::sha512(&raw(&permit).data);
			assert_eq!(permit.hash(), expected);
		});
	}

	#[test]
	fn differs_for_different_session_keys() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;

			let first = permit_by(&crypto, &chain, &a).await;
			let second = permit_by(&crypto, &chain, &a).await;

			assert_ne!(first.hash(), second.hash());
		});
	}

	#[test]
	fn survives_a_round_trip_through_bytes() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;

			let parsed = Permit::from_bytes(&permit.to_bytes().unwrap()).unwrap();

			assert_eq!(parsed.hash(), permit.hash());
		});
	}

	#[test]
	fn does_not_change_with_the_signature() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;
			let mut raw = raw(&permit);
			raw.signature[0] ^= 1;
			let changed = from_raw(&raw);

			assert_ne!(changed.to_bytes().unwrap(), permit.to_bytes().unwrap());
			assert_eq!(changed.hash(), permit.hash());
		});
	}

	#[test]
	fn changes_with_the_data() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;

			let changed = with_data(&permit, |d| d.expires_at += 1);

			assert_ne!(changed.hash(), permit.hash());
		});
	}
}

mod session_permit_to_bytes {
	use super::*;

	#[test]
	fn round_trips_through_from_bytes() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;

			let parsed = Permit::from_bytes(&permit.to_bytes().unwrap()).unwrap();

			assert_eq!(parsed.to_bytes().unwrap(), permit.to_bytes().unwrap());
			assert!(
				parsed
					.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
					.await
					.is_ok()
			);
		});
	}

	#[test]
	fn writes_byte_fields_as_cbor_byte_strings() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;

			let outer = cbor_value(&permit.to_bytes().unwrap());
			assert!(matches!(field(&outer, "data"), Value::Bytes(_)));
			assert!(matches!(field(&outer, "signature"), Value::Bytes(_)));

			let Value::Bytes(data) = field(&outer, "data") else {
				unreachable!()
			};
			let inner = cbor_value(data);
			assert!(matches!(field(&inner, "credential_id"), Value::Bytes(_)));
			assert!(matches!(
				field(&inner, "signing_public_key"),
				Value::Bytes(_)
			));
			assert!(matches!(field(&inner, "ecdh_public_key"), Value::Bytes(_)));
			assert!(matches!(field(&inner, "expires_at"), Value::Integer(_)));
		});
	}

	#[test]
	fn matches_the_test_helpers_wire_format() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;
			let raw = raw(&permit);

			assert_eq!(pack(&raw), permit.to_bytes().unwrap());
			assert_eq!(pack(&unpack::<RawPermitData>(&raw.data)), raw.data);
		});
	}
}

mod session_permit_matches {
	use super::*;

	#[test]
	fn is_true_for_the_keys_it_was_made_for() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let permit = create(&crypto, &chain, &a, &keys).await.unwrap();

			assert!(permit.matches(&keys).unwrap());
		});
	}

	#[test]
	fn is_true_after_both_round_trip_through_bytes() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let permit = create(&crypto, &chain, &a, &keys).await.unwrap();

			let keys = Keys::from_bytes(&crypto, &keys.to_bytes().unwrap())
				.await
				.unwrap();
			let permit = Permit::from_bytes(&permit.to_bytes().unwrap()).unwrap();

			assert!(permit.matches(&keys).unwrap());
		});
	}

	#[test]
	fn is_false_for_other_keys() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;
			let other = Keys::generate(&crypto).await.unwrap();

			assert!(!permit.matches(&other).unwrap());
		});
	}

	#[test]
	fn is_false_when_only_one_key_matches() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let other = Keys::generate(&crypto).await.unwrap();
			let permit = create(&crypto, &chain, &a, &keys).await.unwrap();

			let other_ecdh = with_data(&permit, |d| {
				d.ecdh_public_key = other.ecdh_public_key().clone()
			});
			let other_signing = with_data(&permit, |d| {
				d.signing_public_key = other.signing_public_key().clone()
			});

			assert!(!other_ecdh.matches(&keys).unwrap(), "only signing matches");
			assert!(!other_signing.matches(&keys).unwrap(), "only ecdh matches");
		});
	}

	#[test]
	fn is_false_when_the_permits_keys_are_swapped() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let permit = create(&crypto, &chain, &a, &keys).await.unwrap();

			let swapped = with_data(&permit, |d| {
				std::mem::swap(&mut d.signing_public_key, &mut d.ecdh_public_key)
			});

			assert!(!swapped.matches(&keys).unwrap());
		});
	}

	#[test]
	fn is_false_for_a_permit_with_empty_keys() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let permit = create(&crypto, &chain, &a, &keys).await.unwrap();

			let empty = with_data(&permit, |d| {
				d.signing_public_key = vec![];
				d.ecdh_public_key = vec![];
			});

			assert!(!empty.matches(&keys).unwrap());
		});
	}

	#[test]
	fn fails_for_permit_data_that_cannot_be_read() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let mut raw = raw(&create(&crypto, &chain, &a, &keys).await.unwrap());
			raw.data = b"not permit data".to_vec();

			assert_eq!(code(from_raw(&raw).matches(&keys)), "invalid_permit");
		});
	}

	/// `matches` only says the permit names these keys. It doesn't check the
	/// signature, so a forged permit naming my keys matches too. Callers must
	/// also run `verify_self`.
	#[test]
	fn does_not_check_the_signature() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let mut raw = raw(&create(&crypto, &chain, &a, &keys).await.unwrap());
			raw.signature = vec![0; 64];
			let forged = from_raw(&raw);

			assert!(forged.matches(&keys).unwrap());
			assert_eq!(
				code(
					forged
						.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
						.await
				),
				"invalid_permit"
			);
		});
	}
}

mod data_signature_sign {
	use super::*;

	#[test]
	fn signs_under_the_chains_last_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;

			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;

			assert_eq!(signed.step_hash, chain.head_hash().unwrap());
			let data = verify(
				&crypto,
				&chain,
				&permit,
				&signed.step_hash,
				b"wallet",
				&signed.signature,
			)
			.await
			.unwrap();
			assert_eq!(data.credential_id(), &a.id());
		});
	}

	#[test]
	fn covers_the_label_the_data_the_step_and_the_permit() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;

			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;

			let expected = data_bytes(&signed.step_hash, &permit.hash(), b"wallet");
			assert!(
				crypto
					.verify(keys.signing_public_key(), &expected, &signed.signature)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn is_made_with_the_session_key_not_the_passkeys_chain_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;

			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;

			let expected = data_bytes(&signed.step_hash, &permit.hash(), b"wallet");
			assert!(
				!crypto
					.verify(
						a.passkey.chain_signing_public_key(),
						&expected,
						&signed.signature
					)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn signs_empty_data() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;

			let signed = sign_now(&crypto, &chain, &keys, &permit, b"").await;

			assert!(
				verify(
					&crypto,
					&chain,
					&permit,
					&signed.step_hash,
					b"",
					&signed.signature
				)
				.await
				.is_ok()
			);
		});
	}

	#[test]
	fn signs_under_the_new_head_after_a_step_is_added() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			let step_1 = chain.head_hash().unwrap();
			let (keys, permit) = session(&crypto, &chain, &a).await;
			add(&crypto, &mut chain, &a, &b).await;

			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;

			assert_ne!(signed.step_hash, step_1);
			assert_eq!(signed.step_hash, chain.head_hash().unwrap());
		});
	}

	#[test]
	fn works_on_a_chain_reloaded_without_a_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let reloaded = reload_chain(
				&crypto,
				chain.packed_steps(),
				&a.id(),
				chain.head_hash().unwrap(),
			)
			.await
			.unwrap();

			let signed =
				sign_now(&crypto, &reloaded, &keys, &permit, b"wallet").await;

			assert!(
				verify(
					&crypto,
					&reloaded,
					&permit,
					&signed.step_hash,
					b"wallet",
					&signed.signature
				)
				.await
				.is_ok()
			);
		});
	}

	#[test]
	fn refuses_when_steps_were_rejected() {
		pollster::block_on(async {
			let crypto = crypto();
			let (rejected, a) = chain_with_a_rejected_step(&crypto).await;
			let clean = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &clean, &a).await;

			let result =
				sign(&crypto, &clock(), &rejected, &keys, &permit, b"wallet").await;

			assert_eq!(code(result), "steps_rejected");
		});
	}

	#[test]
	fn refuses_a_permit_for_other_keys() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (_, permit) = session(&crypto, &chain, &a).await;
			let other = Keys::generate(&crypto).await.unwrap();

			let result =
				sign(&crypto, &clock(), &chain, &other, &permit, b"wallet").await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn refuses_a_permit_that_has_expired() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;

			let result = sign(
				&crypto,
				&TestClock(EXPIRES_AT + 1),
				&chain,
				&keys,
				&permit,
				b"wallet",
			)
			.await;

			assert_eq!(code(result), "permit_expired");
		});
	}

	#[test]
	fn still_signs_in_the_permits_last_second() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;

			let result = sign(
				&crypto,
				&TestClock(EXPIRES_AT),
				&chain,
				&keys,
				&permit,
				b"wallet",
			)
			.await;

			assert!(result.is_ok());
		});
	}

	#[test]
	fn refuses_when_the_permits_passkey_was_removed() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			add(&crypto, &mut chain, &a, &b).await;
			let (keys, permit) = session(&crypto, &chain, &b).await;
			remove(&crypto, &mut chain, &a, &b).await;

			let result =
				sign(&crypto, &clock(), &chain, &keys, &permit, b"wallet").await;

			assert_eq!(code(result), "passkey_not_trusted");
		});
	}

	#[test]
	fn refuses_a_permit_from_a_passkey_never_in_the_chain() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let stranger = member(&crypto, 9).await;
			let chain = chain_started_by(&crypto, &a).await;
			let strangers_chain = chain_started_by(&crypto, &stranger).await;
			let (keys, permit) = session(&crypto, &strangers_chain, &stranger).await;

			let result =
				sign(&crypto, &clock(), &chain, &keys, &permit, b"wallet").await;

			assert_eq!(code(result), "passkey_not_trusted");
		});
	}

	#[test]
	fn refuses_a_forged_permit_naming_its_keys() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let mut raw = raw(&permit);
			raw.signature = vec![0; 64];

			let result =
				sign(&crypto, &clock(), &chain, &keys, &from_raw(&raw), b"wallet")
					.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn refuses_a_permit_signed_by_another_key_under_a_trusted_id() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let wrong_key = crypto.sign_generate().await.unwrap();
			let mut raw = raw(&permit);
			raw.signature = crypto
				.sign(&wrong_key.private, &permit_signed_bytes(&raw.data))
				.await
				.unwrap();

			let result =
				sign(&crypto, &clock(), &chain, &keys, &from_raw(&raw), b"wallet")
					.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn refuses_a_permit_changed_after_signing() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let changed = with_data(&permit, |d| d.expires_at += 1);

			let result =
				sign(&crypto, &clock(), &chain, &keys, &changed, b"wallet").await;

			assert_eq!(code(result), "invalid_permit");
		});
	}
}

mod data_signature_verify {
	use super::*;

	#[test]
	fn returns_what_the_permit_says() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;

			let data = verify(
				&crypto,
				&chain,
				&permit,
				&signed.step_hash,
				b"wallet",
				&signed.signature,
			)
			.await
			.unwrap();

			assert_eq!(data.credential_id(), &a.id());
			assert_eq!(data.signing_public_key(), keys.signing_public_key());
			assert_eq!(data.ecdh_public_key(), keys.ecdh_public_key());
			assert_eq!(data.expires_at(), EXPIRES_AT);
		});
	}

	#[test]
	fn rejects_different_data() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;

			let result = verify(
				&crypto,
				&chain,
				&permit,
				&signed.step_hash,
				b"forged",
				&signed.signature,
			)
			.await;

			assert_eq!(code(result), "invalid_signature");
		});
	}

	/// The passkey is still trusted in the later step, so only the step in the
	/// signed bytes stops this.
	#[test]
	fn rejects_a_signature_moved_to_a_later_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;
			add(&crypto, &mut chain, &a, &b).await;
			let step_2 = chain.head_hash().unwrap();

			let moved = verify(
				&crypto,
				&chain,
				&permit,
				&step_2,
				b"wallet",
				&signed.signature,
			)
			.await;
			let original = verify(
				&crypto,
				&chain,
				&permit,
				&signed.step_hash,
				b"wallet",
				&signed.signature,
			)
			.await;

			assert_eq!(code(moved), "invalid_signature");
			assert!(original.is_ok());
		});
	}

	/// Both permits name the same session key, so only the permit in the signed
	/// bytes stops this.
	#[test]
	fn rejects_a_signature_moved_to_another_permit_for_the_same_keys() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let other_permit = Permit::create(
				&crypto,
				&TestClock(NOW + 1),
				&chain,
				a.unlocked.signer(),
				&keys,
				VALID_FOR,
			)
			.await
			.unwrap();
			assert_ne!(other_permit.hash(), permit.hash());
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;

			let result = verify(
				&crypto,
				&chain,
				&other_permit,
				&signed.step_hash,
				b"wallet",
				&signed.signature,
			)
			.await;

			assert_eq!(code(result), "invalid_signature");
		});
	}

	#[test]
	fn rejects_a_signature_claimed_by_another_sessions_permit() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let (_, other_permit) = session(&crypto, &chain, &a).await;
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;

			let result = verify(
				&crypto,
				&chain,
				&other_permit,
				&signed.step_hash,
				b"wallet",
				&signed.signature,
			)
			.await;

			assert_eq!(code(result), "invalid_signature");
		});
	}

	#[test]
	fn rejects_a_changed_signature() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;
			let mut changed = signed.signature.clone();
			let last = changed.len() - 1;
			changed[last] ^= 1;

			let result = verify(
				&crypto,
				&chain,
				&permit,
				&signed.step_hash,
				b"wallet",
				&changed,
			)
			.await;

			assert_eq!(code(result), "invalid_signature");
		});
	}

	#[test]
	fn rejects_malformed_signatures() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;
			let malformed = [
				("empty", vec![]),
				("one byte short", signed.signature[..63].to_vec()),
				("one byte long", [&signed.signature[..], &[0]].concat()),
				("all zeros", vec![0; 64]),
			];

			for (name, signature) in malformed {
				let result = verify(
					&crypto,
					&chain,
					&permit,
					&signed.step_hash,
					b"wallet",
					&signature,
				)
				.await;

				assert_eq!(code(result), "invalid_signature", "{name}");
			}
		});
	}

	#[test]
	fn rejects_a_signature_made_by_another_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (_, permit) = session(&crypto, &chain, &a).await;
			let step = chain.head_hash().unwrap();
			let other = crypto.sign_generate().await.unwrap();
			let signature = crypto
				.sign(
					&other.private,
					&data_bytes(&step, &permit.hash(), b"wallet"),
				)
				.await
				.unwrap();

			let result =
				verify(&crypto, &chain, &permit, &step, b"wallet", &signature).await;

			assert_eq!(code(result), "invalid_signature");
		});
	}

	#[test]
	fn rejects_a_signature_without_the_data_label() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let step = chain.head_hash().unwrap();
			let step_bytes = step.to_bytes().unwrap();
			let permit_bytes = permit.hash().to_bytes().unwrap();
			let unlabelled =
				[&b"wallet"[..], &step_bytes[..], &permit_bytes[..]].concat();
			let as_permit = [
				&b"wallet-session-permit-v1"[..],
				&b"wallet"[..],
				&step_bytes[..],
				&permit_bytes[..],
			]
			.concat();

			for (name, bytes) in
				[("no label", unlabelled), ("permit label", as_permit)]
			{
				let signature = crypto
					.sign(keys.signing_private_key(), &bytes)
					.await
					.unwrap();

				let result =
					verify(&crypto, &chain, &permit, &step, b"wallet", &signature).await;

				assert_eq!(code(result), "invalid_signature", "{name}");
			}
		});
	}

	#[test]
	fn rejects_a_permit_signature_reused_as_a_data_signature() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (_, permit) = session(&crypto, &chain, &a).await;
			let raw = raw(&permit);

			let result = verify(
				&crypto,
				&chain,
				&permit,
				&chain.head_hash().unwrap(),
				&raw.data,
				&raw.signature,
			)
			.await;

			assert_eq!(code(result), "invalid_signature");
		});
	}

	/// The data signature is genuine, made with the session key over the forged
	/// permit's own hash. Only the permit check stops it.
	#[test]
	fn rejects_a_forged_permit_even_with_a_matching_data_signature() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let mut raw = raw(&permit);
			raw.signature = vec![0; 64];
			let forged = from_raw(&raw);
			let step = chain.head_hash().unwrap();
			let signature = crypto
				.sign(
					keys.signing_private_key(),
					&data_bytes(&step, &forged.hash(), b"wallet"),
				)
				.await
				.unwrap();

			let result =
				verify(&crypto, &chain, &forged, &step, b"wallet", &signature).await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn rejects_a_step_that_is_not_in_the_chain() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;

			let result = verify(
				&crypto,
				&chain,
				&permit,
				&Hash::sha512(b"elsewhere"),
				b"wallet",
				&signed.signature,
			)
			.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn accepts_a_removed_passkeys_signature_only_under_a_step_it_was_in() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			add(&crypto, &mut chain, &a, &b).await;
			let (keys, permit) = session(&crypto, &chain, &b).await;
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;
			remove(&crypto, &mut chain, &a, &b).await;
			let step_3 = chain.head_hash().unwrap();

			let then = verify(
				&crypto,
				&chain,
				&permit,
				&signed.step_hash,
				b"wallet",
				&signed.signature,
			)
			.await;
			let now = verify(
				&crypto,
				&chain,
				&permit,
				&step_3,
				b"wallet",
				&signed.signature,
			)
			.await;

			assert!(then.is_ok());
			assert_eq!(code(now), "invalid_permit");
		});
	}

	#[test]
	fn rejects_a_step_from_before_the_passkey_joined() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			let step_1 = chain.head_hash().unwrap();
			add(&crypto, &mut chain, &a, &b).await;
			let (keys, permit) = session(&crypto, &chain, &b).await;
			let signature = crypto
				.sign(
					keys.signing_private_key(),
					&data_bytes(&step_1, &permit.hash(), b"wallet"),
				)
				.await
				.unwrap();

			let result =
				verify(&crypto, &chain, &permit, &step_1, b"wallet", &signature).await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn does_not_check_expiry() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let expired = Permit::create(
				&crypto,
				&TestClock(0),
				&chain,
				a.unlocked.signer(),
				&keys,
				0,
			)
			.await
			.unwrap();
			let step = chain.head_hash().unwrap();
			let signature = crypto
				.sign(
					keys.signing_private_key(),
					&data_bytes(&step, &expired.hash(), b"wallet"),
				)
				.await
				.unwrap();

			let result =
				verify(&crypto, &chain, &expired, &step, b"wallet", &signature).await;

			assert!(result.is_ok());
		});
	}

	#[test]
	fn works_on_a_chain_reloaded_without_a_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;
			let reloaded = reload_chain(
				&crypto,
				chain.packed_steps(),
				&a.id(),
				chain.head_hash().unwrap(),
			)
			.await
			.unwrap();

			let result = verify(
				&crypto,
				&reloaded,
				&permit,
				&signed.step_hash,
				b"wallet",
				&signed.signature,
			)
			.await;

			assert!(result.is_ok());
		});
	}
}

mod session_permit_from_bytes {
	use super::*;

	#[test]
	fn rejects_bytes_that_are_not_a_permit() {
		assert_eq!(code(Permit::from_bytes(b"not a permit")), "invalid_permit");
	}

	#[test]
	fn rejects_an_empty_input() {
		assert_eq!(code(Permit::from_bytes(&[])), "invalid_permit");
	}
}

mod session_keys_unwrap_key {
	use super::*;

	#[test]
	fn unwraps_a_key_wrapped_for_the_session() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let (ephemeral, wrapped) =
				wrap_for(&crypto, keys.ecdh_public_key(), &CONTENT_KEY).await;

			let key = keys
				.unwrap_key(&crypto, &ephemeral, &wrapped)
				.await
				.unwrap();

			assert_eq!(key, CONTENT_KEY);
		});
	}

	#[test]
	fn unwraps_after_a_round_trip_through_bytes() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let (ephemeral, wrapped) =
				wrap_for(&crypto, keys.ecdh_public_key(), &CONTENT_KEY).await;
			let restored = Keys::from_bytes(&crypto, &keys.to_bytes().unwrap())
				.await
				.unwrap();

			let key = restored
				.unwrap_key(&crypto, &ephemeral, &wrapped)
				.await
				.unwrap();

			assert_eq!(key, CONTENT_KEY);
		});
	}

	#[test]
	fn refuses_a_key_wrapped_for_another_session() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let other = Keys::generate(&crypto).await.unwrap();
			let (ephemeral, wrapped) =
				wrap_for(&crypto, other.ecdh_public_key(), &CONTENT_KEY).await;

			let result = keys.unwrap_key(&crypto, &ephemeral, &wrapped).await;

			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn refuses_the_wrong_ephemeral_public_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let (_, wrapped) =
				wrap_for(&crypto, keys.ecdh_public_key(), &CONTENT_KEY).await;
			let (other_ephemeral, _) =
				wrap_for(&crypto, keys.ecdh_public_key(), &CONTENT_KEY).await;

			let result = keys.unwrap_key(&crypto, &other_ephemeral, &wrapped).await;

			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn refuses_an_ephemeral_public_key_that_is_not_a_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let (_, wrapped) =
				wrap_for(&crypto, keys.ecdh_public_key(), &CONTENT_KEY).await;

			for ephemeral in
				[vec![], vec![4; 65], [[4].as_slice(), &[0; 64]].concat()]
			{
				let result = keys.unwrap_key(&crypto, &ephemeral, &wrapped).await;
				assert_eq!(code(result), "invalid_input");
			}
		});
	}

	#[test]
	fn refuses_every_changed_byte_of_the_wrapped_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let (ephemeral, wrapped) =
				wrap_for(&crypto, keys.ecdh_public_key(), &CONTENT_KEY).await;

			for index in 0..wrapped.len() {
				let mut changed = wrapped.clone();
				changed[index] ^= 1;
				let result = keys.unwrap_key(&crypto, &ephemeral, &changed).await;
				assert_eq!(code(result), "invalid_input", "byte {index}");
			}
		});
	}

	#[test]
	fn refuses_a_wrapped_key_of_the_wrong_length() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let (ephemeral, wrapped) =
				wrap_for(&crypto, keys.ecdh_public_key(), &CONTENT_KEY).await;

			for length in [0, 32, 39] {
				let result = keys
					.unwrap_key(&crypto, &ephemeral, &wrapped[..length])
					.await;
				assert_eq!(code(result), "invalid_input", "{length} bytes");
			}
			let longer = [wrapped.as_slice(), &[0; 8]].concat();
			let result = keys.unwrap_key(&crypto, &ephemeral, &longer).await;
			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn the_permit_key_is_the_one_that_unwraps() {
		// Writers wrap to the ECDH key in the permit, not to anything local.
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let permit = create(&crypto, &chain, &a, &keys).await.unwrap();
			let data = permit
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await
				.unwrap();
			let (ephemeral, wrapped) =
				wrap_for(&crypto, data.ecdh_public_key(), &CONTENT_KEY).await;

			let key = keys
				.unwrap_key(&crypto, &ephemeral, &wrapped)
				.await
				.unwrap();

			assert_eq!(key, CONTENT_KEY);
		});
	}
}

mod wrap_key_for_account_recipients {
	use crate::session_keys::recipients::wrap_key_for_account_recipients;

	use super::*;

	#[test]
	fn wraps_for_every_passkey_in_the_last_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let c = member(&crypto, 3).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			add(&crypto, &mut chain, &a, &b).await;
			add(&crypto, &mut chain, &b, &c).await;

			let wrapped = wrap_now(&crypto, &chain, &[]).await.unwrap();

			assert_eq!(passkey_ids(&wrapped), sorted(vec![a.id(), b.id(), c.id()]));
			for m in [&a, &b, &c] {
				assert_eq!(unwrap_as_passkey(&crypto, &wrapped, m).await, CONTENT_KEY);
			}
		});
	}

	#[test]
	fn a_passkey_cannot_unwrap_another_passkeys_entry() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			add(&crypto, &mut chain, &a, &b).await;

			let wrapped = wrap_now(&crypto, &chain, &[]).await.unwrap();

			let result = b
				.unlocked
				.unwrap_key(
					&crypto,
					ephemeral(&wrapped),
					&passkey_entry(&wrapped, &a.id()),
				)
				.await;
			assert!(result.is_err());
		});
	}

	#[test]
	fn leaves_out_a_removed_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			add(&crypto, &mut chain, &a, &b).await;
			remove(&crypto, &mut chain, &a, &b).await;

			let wrapped = wrap_now(&crypto, &chain, &[]).await.unwrap();

			assert_eq!(passkey_ids(&wrapped), vec![a.id()]);
			for (_, entry) in passkey_entries(&wrapped) {
				let result = b
					.unlocked
					.unwrap_key(&crypto, ephemeral(&wrapped), &entry)
					.await;
				assert!(result.is_err());
			}
		});
	}

	#[test]
	fn wraps_for_every_valid_session() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			add(&crypto, &mut chain, &a, &b).await;
			// A passkey can have several sessions, one per device or tab.
			let sessions = [
				session(&crypto, &chain, &a).await,
				session(&crypto, &chain, &a).await,
				session(&crypto, &chain, &b).await,
			];
			let permits = permits_of(&sessions);

			let wrapped = wrap_now(&crypto, &chain, &permits).await.unwrap();

			assert_eq!(session_hashes(&wrapped), sorted_hashes(&permits));
			for (keys, permit) in &sessions {
				assert_eq!(
					unwrap_as_session(&crypto, &wrapped, keys, permit).await,
					CONTENT_KEY
				);
			}
		});
	}

	#[test]
	fn a_session_cannot_unwrap_another_sessions_entry() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, _) = session(&crypto, &chain, &a).await;
			let (_, other_permit) = session(&crypto, &chain, &a).await;

			let wrapped = wrap_now(&crypto, &chain, &[copy(&other_permit)])
				.await
				.unwrap();

			let result = keys
				.unwrap_key(
					&crypto,
					ephemeral(&wrapped),
					&session_entry(&wrapped, &other_permit.hash()),
				)
				.await;
			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn wraps_with_no_permits() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;

			let wrapped = wrap_now(&crypto, &chain, &[]).await.unwrap();

			assert_eq!(passkey_ids(&wrapped), vec![a.id()]);
			assert!(session_hashes(&wrapped).is_empty());
		});
	}

	#[test]
	fn keeps_a_permit_in_its_last_second() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (_, permit) = session(&crypto, &chain, &a).await;
			let hash = permit.hash();

			let wrapped = wrap_at(&crypto, EXPIRES_AT, &chain, &[permit])
				.await
				.unwrap();

			assert_eq!(session_hashes(&wrapped), vec![hash]);
		});
	}

	#[test]
	fn skips_an_expired_permit() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (_, permit) = session(&crypto, &chain, &a).await;

			let wrapped = wrap_at(&crypto, EXPIRES_AT + 1, &chain, &[permit])
				.await
				.unwrap();

			assert!(session_hashes(&wrapped).is_empty());
			assert_eq!(passkey_ids(&wrapped), vec![a.id()]);
		});
	}

	#[test]
	fn skips_a_permit_whose_ecdh_key_was_swapped() {
		// The attack this guards against: the backend puts its own key in a
		// real permit, so writers would encrypt to it.
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (_, permit) = session(&crypto, &chain, &a).await;
			let backend = crypto.ecdh_generate().await.unwrap();
			let swapped = with_data(&permit, |data| {
				data.ecdh_public_key = backend.public.clone();
			});

			let wrapped = wrap_now(&crypto, &chain, &[swapped]).await.unwrap();

			assert!(session_hashes(&wrapped).is_empty());
		});
	}

	#[test]
	fn skips_a_permit_whose_expiry_was_extended() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (_, permit) = session(&crypto, &chain, &a).await;
			let extended = with_data(&permit, |data| {
				data.expires_at = EXPIRES_AT + VALID_FOR;
			});

			let wrapped = wrap_at(&crypto, EXPIRES_AT + 1, &chain, &[extended])
				.await
				.unwrap();

			assert!(session_hashes(&wrapped).is_empty());
		});
	}

	#[test]
	fn skips_a_permit_signed_with_another_key_under_a_trusted_id() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let forged = forged_permit(&crypto, &a.id()).await;

			let wrapped = wrap_now(&crypto, &chain, &[forged]).await.unwrap();

			assert!(session_hashes(&wrapped).is_empty());
		});
	}

	#[test]
	fn skips_a_permit_from_another_chain() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let other_a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let other_chain = chain_started_by(&crypto, &other_a).await;
			let (_, permit) = session(&crypto, &other_chain, &other_a).await;

			let wrapped = wrap_now(&crypto, &chain, &[permit]).await.unwrap();

			assert!(session_hashes(&wrapped).is_empty());
		});
	}

	#[test]
	fn skips_a_permit_from_a_removed_passkey() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			add(&crypto, &mut chain, &a, &b).await;
			let (_, permit) = session(&crypto, &chain, &b).await;
			remove(&crypto, &mut chain, &a, &b).await;

			let wrapped = wrap_now(&crypto, &chain, &[permit]).await.unwrap();

			assert!(session_hashes(&wrapped).is_empty());
		});
	}

	#[test]
	fn skips_a_permit_whose_data_cant_be_read() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let unreadable = from_raw(&RawPermit {
				data: b"not permit data".to_vec(),
				signature: vec![0; 64],
			});

			let wrapped = wrap_now(&crypto, &chain, &[unreadable]).await.unwrap();

			assert!(session_hashes(&wrapped).is_empty());
		});
	}

	#[test]
	fn keeps_only_the_valid_permits_from_a_mixed_list() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (_, first) = session(&crypto, &chain, &a).await;
			let (_, second) = session(&crypto, &chain, &a).await;
			let expired = Permit::create(
				&crypto,
				&TestClock(0),
				&chain,
				a.unlocked.signer(),
				&Keys::generate(&crypto).await.unwrap(),
				60,
			)
			.await
			.unwrap();
			let forged = forged_permit(&crypto, &a.id()).await;
			let expected = sorted_hashes(&[copy(&first), copy(&second)]);

			let wrapped =
				wrap_now(&crypto, &chain, &[forged, first, expired, second])
					.await
					.unwrap();

			assert_eq!(session_hashes(&wrapped), expected);
		});
	}

	#[test]
	fn refuses_a_chain_with_rejected_steps() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, _) = chain_with_a_rejected_step(&crypto).await;

			let result = wrap_now(&crypto, &chain, &[]).await;

			assert_eq!(code(result), "steps_rejected");
		});
	}

	#[test]
	fn works_on_a_chain_reloaded_without_a_passkey() {
		// Writers only need public keys, so a reloaded tab can still write.
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let reloaded = reload_chain(
				&crypto,
				chain.packed_steps(),
				&a.id(),
				chain.head_hash().unwrap(),
			)
			.await
			.unwrap();

			let wrapped = wrap_now(&crypto, &reloaded, &[copy(&permit)])
				.await
				.unwrap();

			assert_eq!(unwrap_as_passkey(&crypto, &wrapped, &a).await, CONTENT_KEY);
			assert_eq!(
				unwrap_as_session(&crypto, &wrapped, &keys, &permit).await,
				CONTENT_KEY
			);
		});
	}

	#[test]
	fn uses_a_fresh_throwaway_key_each_call() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;

			let first = wrap_now(&crypto, &chain, &[]).await.unwrap();
			let second = wrap_now(&crypto, &chain, &[]).await.unwrap();

			assert_ne!(ephemeral(&first), ephemeral(&second));
			assert_ne!(
				passkey_entry(&first, &a.id()),
				passkey_entry(&second, &a.id())
			);
		});
	}

	#[test]
	fn an_entry_only_unwraps_with_its_own_throwaway_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;

			let first = wrap_now(&crypto, &chain, &[]).await.unwrap();
			let second = wrap_now(&crypto, &chain, &[]).await.unwrap();

			let result = a
				.unlocked
				.unwrap_key(
					&crypto,
					ephemeral(&second),
					&passkey_entry(&first, &a.id()),
				)
				.await;
			assert!(result.is_err());
		});
	}

	#[test]
	fn the_throwaway_key_is_not_a_recipients_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;

			let wrapped = wrap_now(&crypto, &chain, &[permit]).await.unwrap();

			assert_ne!(ephemeral(&wrapped), a.passkey.ecdh_public_key());
			assert_ne!(ephemeral(&wrapped), keys.ecdh_public_key());
		});
	}

	#[test]
	fn never_contains_the_content_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (_, permit) = session(&crypto, &chain, &a).await;

			let wrapped = wrap_now(&crypto, &chain, &[permit]).await.unwrap();

			assert!(!contains(ephemeral(&wrapped), &CONTENT_KEY[..8]));
			for (_, entry) in passkey_entries(&wrapped) {
				assert!(!contains(&entry, &CONTENT_KEY[..8]));
			}
			for (_, entry) in session_entries(&wrapped) {
				assert!(!contains(&entry, &CONTENT_KEY[..8]));
			}
		});
	}

	#[test]
	fn refuses_a_content_key_that_is_not_32_bytes() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;

			// 16, 24 and 40 are valid AES-KW inputs, so this needs its own check.
			for length in [0, 16, 24, 31, 33, 40] {
				let result = wrap_key_for_account_recipients(
					&crypto,
					&clock(),
					&chain,
					&[],
					&vec![5; length],
				)
				.await;
				assert_eq!(code(result), "invalid_input", "{length} bytes");
			}
		});
	}
}

mod permit_version {
	use super::*;

	#[test]
	fn a_new_permit_is_version_1() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;

			let data: RawPermitData = unpack(&raw(&permit).data);

			assert_eq!(data.version, Some(version(1)));
		});
	}

	#[test]
	fn the_version_is_in_the_signed_and_hashed_bytes() {
		// The signature and the hash cover exactly `data`, so changing the
		// version after signing breaks the permit.
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;
			let raw = raw(&permit);
			let data: RawPermitData = unpack(&raw.data);

			assert_eq!(data.version, Some(version(1)));
			assert!(
				crypto
					.verify(
						a.passkey.chain_signing_public_key(),
						&permit_signed_bytes(&raw.data),
						&raw.signature
					)
					.await
					.unwrap()
			);
			assert_eq!(permit.hash(), Hash::sha512(&raw.data));
		});
	}

	#[test]
	fn verify_self_rejects_a_correctly_signed_permit_with_an_unknown_version() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();

			for unknown in [0, 2, 255] {
				let permit =
					versioned_permit(&crypto, &a, &keys, Some(version(unknown))).await;

				let result = permit
					.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
					.await;

				assert_eq!(code(result), "unsupported_version", "version {unknown}");
			}
		});
	}

	#[test]
	fn verify_self_rejects_a_correctly_signed_permit_without_a_version() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let permit = versioned_permit(&crypto, &a, &keys, None).await;

			let result = permit
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await;

			assert_eq!(code(result), "unsupported_version");
		});
	}

	#[test]
	fn verify_self_rejects_a_version_that_is_not_a_number() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let permit =
				versioned_permit(&crypto, &a, &keys, Some(Value::Text("1".into())))
					.await;

			let result = permit
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn verify_rejects_data_signed_under_a_permit_with_an_unknown_version() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let permit = versioned_permit(&crypto, &a, &keys, Some(version(2))).await;
			let step = chain.head_hash().unwrap();
			let signature = crypto
				.sign(
					keys.signing_private_key(),
					&data_bytes(&step, &permit.hash(), b"wallet"),
				)
				.await
				.unwrap();

			let result =
				verify(&crypto, &chain, &permit, &step, b"wallet", &signature).await;

			assert_eq!(code(result), "unsupported_version");
		});
	}

	#[test]
	fn sign_refuses_a_permit_with_an_unknown_version() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let permit = versioned_permit(&crypto, &a, &keys, Some(version(2))).await;

			let result =
				sign(&crypto, &clock(), &chain, &keys, &permit, b"wallet").await;

			assert_eq!(code(result), "unsupported_version");
		});
	}

	#[test]
	fn wrapping_skips_a_permit_with_an_unknown_version() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let newer = versioned_permit(&crypto, &a, &keys, Some(version(2))).await;
			let (_, current) = session(&crypto, &chain, &a).await;
			let expected = vec![current.hash()];

			let wrapped = wrap_now(&crypto, &chain, &[newer, current]).await.unwrap();

			assert_eq!(session_hashes(&wrapped), expected);
		});
	}
}

// ==================================================================
// Helpers
// ==================================================================

fn crypto() -> TestCrypto {
	TestCrypto::new(&[0; 32])
}

fn clock() -> TestClock {
	TestClock(NOW)
}

/// A passkey made with `Passkey::new`, with its unlocked keys.
struct Member {
	passkey: Passkey,
	unlocked: Unlocked,
}

impl Member {
	fn id(&self) -> Vec<u8> {
		self.passkey.credential_id().clone()
	}
}

async fn member(crypto: &TestCrypto, id: u8) -> Member {
	let (passkey, unlocked) =
		Passkey::new(crypto, vec![id; 16], vec![4; 32], &[id; 32])
			.await
			.unwrap();
	Member { passkey, unlocked }
}

async fn chain_started_by(crypto: &TestCrypto, first: &Member) -> Chain {
	let (chain, _) = create_chain(
		crypto,
		first.passkey.clone(),
		first.unlocked.signer().clone(),
	)
	.await
	.unwrap();
	chain
}

async fn add(
	crypto: &TestCrypto,
	chain: &mut Chain,
	by: &Member,
	new: &Member,
) {
	let step = create_next_step_adding_passkey(
		crypto,
		chain,
		new.passkey.clone(),
		by.unlocked.signer().clone(),
		new.unlocked.signer().clone(),
	)
	.await
	.unwrap();
	chain.append(crypto, step).await.unwrap();
}

async fn remove(
	crypto: &TestCrypto,
	chain: &mut Chain,
	by: &Member,
	removed: &Member,
) {
	let step = create_next_step_removing_passkey(
		crypto,
		chain,
		&removed.id(),
		by.unlocked.signer().clone(),
	)
	.await
	.unwrap();
	chain.append(crypto, step).await.unwrap();
}

/// A chain started by A, where a step adding B is accepted and a competing
/// step adding C (also on step 1) is rejected.
async fn chain_with_a_rejected_step(crypto: &TestCrypto) -> (Chain, Member) {
	let a = member(crypto, 1).await;
	let b = member(crypto, 2).await;
	let c = member(crypto, 3).await;
	let chain = chain_started_by(crypto, &a).await;
	let adding_b = create_next_step_adding_passkey(
		crypto,
		&chain,
		b.passkey.clone(),
		a.unlocked.signer().clone(),
		b.unlocked.signer().clone(),
	)
	.await
	.unwrap();
	let adding_c = create_next_step_adding_passkey(
		crypto,
		&chain,
		c.passkey.clone(),
		a.unlocked.signer().clone(),
		c.unlocked.signer().clone(),
	)
	.await
	.unwrap();
	let mut steps = chain.packed_steps();
	steps.push(adding_b);
	steps.push(adding_c);

	let loaded = load_chain(
		crypto,
		steps,
		&a.id(),
		a.passkey.chain_signing_public_key(),
		None,
	)
	.await
	.unwrap();
	assert_eq!(loaded.rejected_steps(), 1);
	(loaded, a)
}

async fn create(
	crypto: &TestCrypto,
	chain: &Chain,
	signer: &Member,
	keys: &Keys,
) -> Result<Permit, Error> {
	Permit::create(
		crypto,
		&clock(),
		chain,
		signer.unlocked.signer(),
		keys,
		VALID_FOR,
	)
	.await
}

/// A permit from `signer` for fresh session keys.
async fn permit_by(
	crypto: &TestCrypto,
	chain: &Chain,
	signer: &Member,
) -> Permit {
	let keys = Keys::generate(crypto).await.unwrap();
	create(crypto, chain, signer, &keys).await.unwrap()
}

/// Fresh session keys and a permit for them, signed by `signer`.
async fn session(
	crypto: &TestCrypto,
	chain: &Chain,
	signer: &Member,
) -> (Keys, Permit) {
	let keys = Keys::generate(crypto).await.unwrap();
	let permit = create(crypto, chain, signer, &keys).await.unwrap();
	(keys, permit)
}

/// Signs `data` with the session, at the test clock's time.
async fn sign_now(
	crypto: &TestCrypto,
	chain: &Chain,
	keys: &Keys,
	permit: &Permit,
	data: &[u8],
) -> DataSignature {
	sign(crypto, &clock(), chain, keys, permit, data)
		.await
		.unwrap()
}

/// What a data signature covers, written out by hand so the tests pin the
/// format: the label, the data, the step, then the permit, each hash as its
/// CBOR `[alg, hash]` bytes.
fn data_bytes(step: &Hash, permit_hash: &Hash, data: &[u8]) -> Vec<u8> {
	[
		&b"wallet-data-v1"[..],
		data,
		&step.to_bytes().unwrap()[..],
		&permit_hash.to_bytes().unwrap()[..],
	]
	.concat()
}

/// Same wire format as `Keys`, with public fields for tampering.
#[derive(Serialize, Deserialize)]
struct RawKeys {
	#[serde(with = "serde_bytes")]
	signing_public_key: Vec<u8>,
	#[serde(with = "serde_bytes")]
	signing_private_key: Vec<u8>,
	#[serde(with = "serde_bytes")]
	ecdh_public_key: Vec<u8>,
	#[serde(with = "serde_bytes")]
	ecdh_private_key: Vec<u8>,
}

fn raw_keys(keys: &Keys) -> RawKeys {
	unpack(&keys.to_bytes().unwrap())
}

async fn load_raw_keys(
	crypto: &TestCrypto,
	raw: &RawKeys,
) -> Result<Keys, Error> {
	Keys::from_bytes(crypto, &pack(raw)).await
}

/// Same wire format as `SessionPermit`, with public fields for tampering.
#[derive(Serialize, Deserialize)]
struct RawPermit {
	#[serde(with = "serde_bytes")]
	data: Vec<u8>,
	#[serde(with = "serde_bytes")]
	signature: Vec<u8>,
}

/// Same wire format as `SessionPermitData`, with public fields for tampering.
/// The version can be anything, or missing.
#[derive(Serialize, Deserialize)]
struct RawPermitData {
	#[serde(default, skip_serializing_if = "Option::is_none")]
	version: Option<Value>,
	#[serde(with = "serde_bytes")]
	credential_id: Vec<u8>,
	#[serde(with = "serde_bytes")]
	signing_public_key: Vec<u8>,
	#[serde(with = "serde_bytes")]
	ecdh_public_key: Vec<u8>,
	expires_at: u64,
}

fn raw(permit: &Permit) -> RawPermit {
	unpack(&permit.to_bytes().unwrap())
}

fn from_raw(raw: &RawPermit) -> Permit {
	Permit::from_bytes(&pack(raw)).unwrap()
}

/// `permit` with its data changed by `change`, keeping the old signature.
fn with_data(
	permit: &Permit,
	change: impl FnOnce(&mut RawPermitData),
) -> Permit {
	let mut raw = raw(permit);
	let mut data: RawPermitData = unpack(&raw.data);
	change(&mut data);
	raw.data = pack(&data);
	from_raw(&raw)
}

fn pack<T: Serialize>(value: &T) -> Vec<u8> {
	let mut bytes = Vec::new();
	ciborium::into_writer(value, &mut bytes).unwrap();
	bytes
}

fn unpack<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> T {
	ciborium::from_reader(bytes).unwrap()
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

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
	haystack.windows(needle.len()).any(|w| w == needle)
}

/// The error code of a result that should have failed.
fn code<T>(result: Result<T, Error>) -> &'static str {
	match result {
		Ok(_) => panic!("expected an error"),
		Err(error) => error.code(),
	}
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

/// Wraps `CONTENT_KEY` for the account at the test clock's time.
async fn wrap_now(
	crypto: &TestCrypto,
	chain: &Chain,
	permits: &[Permit],
) -> Result<WrappedKeys, Error> {
	wrap_key_for_account_recipients(
		crypto,
		&clock(),
		chain,
		permits,
		&CONTENT_KEY,
	)
	.await
}

/// Wraps `CONTENT_KEY` for the account at `now`.
async fn wrap_at(
	crypto: &TestCrypto,
	now: u64,
	chain: &Chain,
	permits: &[Permit],
) -> Result<WrappedKeys, Error> {
	wrap_key_for_account_recipients(
		crypto,
		&TestClock(now),
		chain,
		permits,
		&CONTENT_KEY,
	)
	.await
}

// The only helpers that read `WrappedKeys`' fields, so a rename only
// touches these.

fn ephemeral(wrapped: &WrappedKeys) -> &Vec<u8> {
	&wrapped.ephemeral_public_key
}

/// (credential ID, wrapped key) for each passkey entry.
fn passkey_entries(wrapped: &WrappedKeys) -> Vec<(Vec<u8>, Vec<u8>)> {
	wrapped
		.wrapped_passkeys
		.iter()
		.map(|e| (e.credential_id.clone(), e.wrapped_key.clone()))
		.collect()
}

/// (permit hash, wrapped key) for each session entry.
fn session_entries(wrapped: &WrappedKeys) -> Vec<(Hash, Vec<u8>)> {
	wrapped
		.wrapped_permits
		.iter()
		.map(|e| (e.permit_hash, e.wrapped_key.clone()))
		.collect()
}

fn passkey_ids(wrapped: &WrappedKeys) -> Vec<Vec<u8>> {
	sorted(
		passkey_entries(wrapped)
			.into_iter()
			.map(|(id, _)| id)
			.collect(),
	)
}

fn session_hashes(wrapped: &WrappedKeys) -> Vec<Hash> {
	let mut hashes: Vec<_> = session_entries(wrapped)
		.into_iter()
		.map(|(h, _)| h)
		.collect();
	hashes.sort();
	hashes
}

fn passkey_entry(wrapped: &WrappedKeys, id: &[u8]) -> Vec<u8> {
	passkey_entries(wrapped)
		.into_iter()
		.find(|(entry_id, _)| entry_id == id)
		.map(|(_, key)| key)
		.expect("no entry for this passkey")
}

fn session_entry(wrapped: &WrappedKeys, hash: &Hash) -> Vec<u8> {
	session_entries(wrapped)
		.into_iter()
		.find(|(entry_hash, _)| entry_hash == hash)
		.map(|(_, key)| key)
		.expect("no entry for this permit")
}

async fn unwrap_as_passkey(
	crypto: &TestCrypto,
	wrapped: &WrappedKeys,
	member: &Member,
) -> Vec<u8> {
	member
		.unlocked
		.unwrap_key(
			crypto,
			ephemeral(wrapped),
			&passkey_entry(wrapped, &member.id()),
		)
		.await
		.unwrap()
}

async fn unwrap_as_session(
	crypto: &TestCrypto,
	wrapped: &WrappedKeys,
	keys: &Keys,
	permit: &Permit,
) -> Vec<u8> {
	keys
		.unwrap_key(
			crypto,
			ephemeral(wrapped),
			&session_entry(wrapped, &permit.hash()),
		)
		.await
		.unwrap()
}

fn sorted(mut ids: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
	ids.sort();
	ids
}

fn sorted_hashes(permits: &[Permit]) -> Vec<Hash> {
	let mut hashes: Vec<_> = permits.iter().map(|p| p.hash()).collect();
	hashes.sort();
	hashes
}

fn permits_of(sessions: &[(Keys, Permit)]) -> Vec<Permit> {
	sessions.iter().map(|(_, permit)| copy(permit)).collect()
}

/// `Permit` isn't `Clone`; a byte round trip gives an identical one.
fn copy(permit: &Permit) -> Permit {
	Permit::from_bytes(&permit.to_bytes().unwrap()).unwrap()
}

/// A well-formed permit naming `credential_id`, signed with the right label
/// but by a key that isn't that passkey's.
async fn forged_permit(crypto: &TestCrypto, credential_id: &[u8]) -> Permit {
	let session = Keys::generate(crypto).await.unwrap();
	let stranger = crypto.sign_generate().await.unwrap();
	let data = pack(&RawPermitData {
		version: Some(version(1)),
		credential_id: credential_id.to_vec(),
		signing_public_key: session.signing_public_key().clone(),
		ecdh_public_key: session.ecdh_public_key().clone(),
		expires_at: EXPIRES_AT,
	});
	let signature = crypto
		.sign(&stranger.private, &permit_signed_bytes(&data))
		.await
		.unwrap();
	from_raw(&RawPermit { data, signature })
}

fn version(n: u64) -> Value {
	Value::Integer(n.into())
}

/// A permit for `keys` that would check out if it weren't for its version:
/// properly signed by `signer`'s passkey, with the permit label.
async fn versioned_permit(
	crypto: &TestCrypto,
	signer: &Member,
	keys: &Keys,
	version: Option<Value>,
) -> Permit {
	let data = pack(&RawPermitData {
		version,
		credential_id: signer.id(),
		signing_public_key: keys.signing_public_key().clone(),
		ecdh_public_key: keys.ecdh_public_key().clone(),
		expires_at: EXPIRES_AT,
	});
	let signature = signer
		.unlocked
		.signer()
		.sign_permit(crypto, &data)
		.await
		.unwrap();
	from_raw(&RawPermit { data, signature })
}
