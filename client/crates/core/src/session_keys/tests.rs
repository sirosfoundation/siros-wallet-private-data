use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::value::Value;
use coset::{
	Algorithm, AsCborValue, CborSerializable, CoseEncrypt, CoseKey, CoseSign1,
	CoseSign1Builder, Header, HeaderBuilder, Label, ProtectedHeader,
	TaggedCborSerializable,
	cwt::{ClaimName, ClaimsSet, ClaimsSetBuilder, Timestamp},
	iana,
};
use serde::{Deserialize, Serialize};

/// A named mutation case: (description, closure over the structure).
type ClaimsSetCase = (&'static str, Box<dyn Fn(&mut ClaimsSet)>);
/// Like [ClaimsSetCase], for closures borrowing the test's fixtures.
type RawKeysCase<'a> = (&'static str, Box<dyn Fn(&mut RawKeys) + 'a>);

use super::Error;
use super::keys::Keys;
use super::permit::Permit;
use super::recipients::encrypt_for_account_recipients;
use super::signature::{DataSignature, sign, verify};
use crate::algorithms::{Alg, Curve, EncryptAlg, KeyAgreementAlg, SignAlg};
use crate::cose::encryption::{Recipient, encrypt};
use crate::cose::keys::{
	Key, PublicKey, RecipientKey, SigningKey, to_cose_key,
};
use crate::cose::resources::{ENCAPSULATED_KEY, PAYLOAD_HASH_ALG, Typ};
use crate::cose::signing::{create_hash_envelope, create_sign1, verify_sign1};
use crate::deps::crypto::Crypto;
use crate::deps::test_clock::TestClock;
use crate::deps::test_crypto::TestCrypto;
use crate::hash::Hash;
use crate::resources::CoreError;
use crate::trusted_passkey_chain::{
	Chain, ChainSigner, Passkey, PasskeyRecords, Unlocked, create_chain,
	create_next_step_adding_passkey, create_next_step_removing_passkey,
	load_chain, reload_chain,
};

const NOW: u64 = 1_800_000_000;
const VALID_FOR: u64 = 24 * 60 * 60;
const EXPIRES_AT: u64 = NOW + VALID_FOR;
const PLAINTEXT: &[u8] = b"the wallet";
const AAD: &[u8] = b"object header";

/// Written out here rather than imported, so the tests pin the format.
const TYP: i64 = 16;
const ECDH_KEY_CLAIM: i64 = -65537;
const STEP_HASH_HEADER: i64 = -65537;
const PERMIT_HASH_HEADER: i64 = -65538;

mod session_keys_generate {
	use super::*;

	#[test]
	fn signing_private_key_matches_the_public_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();

			let sig = crypto
				.sign(keys.sign_alg(), keys.signing_private_key(), b"data")
				.await
				.unwrap();

			assert!(
				crypto
					.verify(
						keys.sign_alg(),
						signing_public(&keys).bytes(),
						b"data",
						&sig
					)
					.await
					.unwrap()
			);
		});
	}

	#[test]
	fn recipient_private_key_matches_the_public_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let curve = curve_of(&recipient_public(&keys));
			let other = crypto.ecdh_generate(curve).await.unwrap();

			let mine = crypto
				.ecdh(curve, keys.recipient_private_key(), &other.public)
				.await
				.unwrap();
			let theirs = crypto
				.ecdh(curve, &other.private, recipient_public(&keys).bytes())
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
			assert_ne!(
				first.recipient_private_key(),
				second.recipient_private_key()
			);
		});
	}

	#[test]
	fn uses_separate_signing_and_ecdh_keys() {
		pollster::block_on(async {
			let keys = Keys::generate(&crypto()).await.unwrap();

			assert_ne!(signing_public(&keys), recipient_public(&keys));
			assert_ne!(keys.signing_private_key(), keys.recipient_private_key());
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

			assert_eq!(signing_public(&loaded), signing_public(&keys));
			assert_eq!(loaded.signing_private_key(), keys.signing_private_key());
			assert_eq!(recipient_public(&loaded), recipient_public(&keys));
			assert_eq!(loaded.recipient_private_key(), keys.recipient_private_key());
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
			let curve = curve_of(&recipient_public(&keys));
			let other = crypto.ecdh_generate(curve).await.unwrap();

			let sig = crypto
				.sign(loaded.sign_alg(), loaded.signing_private_key(), b"data")
				.await
				.unwrap();
			let mine = crypto
				.ecdh(curve, loaded.recipient_private_key(), &other.public)
				.await
				.unwrap();
			let theirs = crypto
				.ecdh(curve, &other.private, recipient_public(&keys).bytes())
				.await
				.unwrap();

			assert!(
				crypto
					.verify(
						keys.sign_alg(),
						signing_public(&keys).bytes(),
						b"data",
						&sig
					)
					.await
					.unwrap()
			);
			assert_eq!(mine, theirs);
		});
	}

	#[test]
	fn writes_the_private_keys_as_cbor_byte_strings() {
		pollster::block_on(async {
			let keys = Keys::generate(&crypto()).await.unwrap();

			let value = cbor_value(&keys.to_bytes().unwrap());

			for name in ["signing_private_key", "recipient_private_key"] {
				assert!(matches!(field(&value, name), Value::Bytes(_)), "{name}");
			}
		});
	}

	/// The keys may be a hybrid KEM's later, so no stored name says ECDH.
	#[test]
	fn writes_no_ecdh_field() {
		pollster::block_on(async {
			let keys = Keys::generate(&crypto()).await.unwrap();

			let Value::Map(entries) = cbor_value(&keys.to_bytes().unwrap()) else {
				unreachable!()
			};

			for (key, _) in entries {
				let Value::Text(name) = key else {
					unreachable!()
				};
				assert!(!name.starts_with("ecdh"), "{name}");
			}
		});
	}

	/// Readers use the stored algs, not `CURRENT`, so keys made before an
	/// algorithm change keep working.
	#[test]
	fn stores_the_algs_it_was_made_with() {
		pollster::block_on(async {
			let keys = Keys::generate(&crypto()).await.unwrap();

			let raw = raw_keys(&keys);

			assert_eq!(raw.sign_alg, SignAlg::CURRENT);
			assert_eq!(raw.curve, Curve::CURRENT);
			assert_eq!(raw.recipient_alg, KeyAgreementAlg::CURRENT);
			assert_eq!(keys.signing_key().unwrap().alg(), SignAlg::CURRENT);
			assert_eq!(
				keys.recipient_key().unwrap().alg(),
				KeyAgreementAlg::CURRENT
			);
			assert!(matches!(
				recipient_public(&keys),
				PublicKey::Ec2(curve, _) if curve == Curve::CURRENT
			));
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

			let result = Keys::from_bytes(&crypto, &permit.to_bytes()).await;

			assert_eq!(code(result), "invalid_keys");
		});
	}

	#[test]
	fn rejects_a_missing_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();

			for name in [
				"sign_alg",
				"curve",
				"recipient_alg",
				"signing_public_key",
				"signing_private_key",
				"recipient_public_key",
				"recipient_private_key",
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

			let cases: Vec<RawKeysCase> = vec![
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
					"recipient private key from another pair",
					Box::new(|k| {
						k.recipient_private_key = other.recipient_private_key.clone()
					}),
				),
				(
					"recipient public key from another pair",
					Box::new(|k| {
						k.recipient_public_key = other.recipient_public_key.clone()
					}),
				),
				(
					"public keys swapped",
					Box::new(|k| {
						std::mem::swap(
							&mut k.signing_public_key,
							&mut k.recipient_public_key,
						)
					}),
				),
				(
					"private keys swapped",
					Box::new(|k| {
						std::mem::swap(
							&mut k.signing_private_key,
							&mut k.recipient_private_key,
						)
					}),
				),
				(
					"signing key labelled with another curve",
					Box::new(|k| {
						k.signing_public_key =
							PublicKey::Ec2(Curve::P521, k.signing_public_key.bytes().to_vec())
					}),
				),
				(
					"recipient key labelled with another curve than stored",
					Box::new(|k| {
						k.recipient_public_key = PublicKey::Ec2(
							Curve::P521,
							k.recipient_public_key.bytes().to_vec(),
						)
					}),
				),
				(
					"stored curve isn't the recipient key's",
					Box::new(|k| k.curve = Curve::P521),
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
			let signing_off_curve = [&[0x04][..], &[0x01; 96][..]].concat();
			let recipient_off_curve = [&[0x04][..], &[0x01; 96][..]].concat();
			let signing =
				|bytes: Vec<u8>| PublicKey::Ec2(SignAlg::CURRENT.curve(), bytes);
			let recipient = |bytes: Vec<u8>| PublicKey::Ec2(Curve::CURRENT, bytes);

			let cases: Vec<RawKeysCase> = vec![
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
					Box::new(|k| k.signing_public_key = signing(b"garbage".to_vec())),
				),
				(
					"signing public key is empty",
					Box::new(|k| k.signing_public_key = signing(vec![])),
				),
				(
					"signing public key is off the curve",
					Box::new(|k| {
						k.signing_public_key = signing(signing_off_curve.clone())
					}),
				),
				(
					"recipient private key is garbage",
					Box::new(|k| k.recipient_private_key = b"garbage".to_vec()),
				),
				(
					"recipient private key is empty",
					Box::new(|k| k.recipient_private_key = vec![]),
				),
				(
					"recipient public key is garbage",
					Box::new(|k| k.recipient_public_key = recipient(b"garbage".to_vec())),
				),
				(
					"recipient public key is empty",
					Box::new(|k| k.recipient_public_key = recipient(vec![])),
				),
				(
					"recipient public key is off the curve",
					Box::new(|k| {
						k.recipient_public_key = recipient(recipient_off_curve.clone())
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
			assert_eq!(data.signing_key(), &keys.signing_key().unwrap());
			assert_eq!(data.recipient_key(), &keys.recipient_key().unwrap());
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

	/// The expiry is a CWT `exp`, a signed integer: the largest one fits, one
	/// more is refused rather than wrapped or capped.
	#[test]
	fn refuses_an_expiry_past_the_cwt_range() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let largest = i64::MAX as u64 - NOW;

			let fits = Permit::create(
				&crypto,
				&clock(),
				&chain,
				a.unlocked.signer(),
				&keys,
				largest,
			)
			.await
			.unwrap();
			assert_eq!(fits.data().unwrap().expires_at(), i64::MAX as u64);

			for valid_for in [largest + 1, u64::MAX] {
				let result = Permit::create(
					&crypto,
					&clock(),
					&chain,
					a.unlocked.signer(),
					&keys,
					valid_for,
				)
				.await;
				assert_eq!(code(result), "invalid_input", "{valid_for}");
			}
		});
	}

	#[test]
	fn never_holds_the_session_private_keys() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();

			let bytes = create(&crypto, &chain, &a, &keys).await.unwrap().to_bytes();

			assert!(!contains(&bytes, keys.signing_private_key()));
			assert!(!contains(&bytes, keys.recipient_private_key()));
		});
	}

	#[test]
	fn is_a_cose_sign1_signed_by_the_chain_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let permit = create(&crypto, &chain, &a, &keys).await.unwrap();

			let sign1 = sign1_of(&permit.to_bytes());

			assert!(
				verify_sign1(&crypto, &sign1, a.passkey.chain_signing_key())
					.await
					.is_ok()
			);
			assert!(
				verify_sign1(&crypto, &sign1, &keys.signing_key().unwrap())
					.await
					.is_err()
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
			let wrong_key = crypto.sign_generate(SignAlg::CURRENT).await.unwrap();
			let posing_as_a =
				ChainSigner::new(a.id(), SignAlg::CURRENT, wrong_key.private);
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
			assert_eq!(data.signing_key(), &keys.signing_key().unwrap());
			assert_eq!(data.recipient_key(), &keys.recipient_key().unwrap());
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
			let wrong_key = crypto.sign_generate(SignAlg::CURRENT).await.unwrap();
			let permit = permit_by(&crypto, &chain, &a).await;
			let forged =
				signed_permit(&crypto, &wrong_key.private, &claims(&raw_data(&permit)))
					.await;

			let result = forged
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
			let other = crypto.sign_generate(SignAlg::CURRENT).await.unwrap();
			let permit = with_data(&permit_by(&crypto, &chain, &a).await, |d| {
				d.signing_key = SigningKey::new(
					PublicKey::Ec2(SignAlg::CURRENT.curve(), other.public),
					SignAlg::CURRENT,
				)
				.unwrap()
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
			let other = crypto.ecdh_generate(Curve::CURRENT).await.unwrap();
			let permit = with_data(&permit_by(&crypto, &chain, &a).await, |d| {
				d.recipient_key = recipient_key_of(other.public)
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
			let permit = permit_by(&crypto, &chain, &a).await;
			let mut signature = sign1_of(&permit.to_bytes()).signature;
			let last = signature.len() - 1;
			signature[last] ^= 1;

			let result = with_signature(&permit, signature)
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
			let permit = permit_by(&crypto, &chain, &a).await;

			let result = with_signature(&permit, vec![])
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await;

			assert_eq!(code(result), "invalid_permit");
		});
	}

	#[test]
	fn rejects_claims_that_cant_be_read() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;

			let result = with_payload(&permit, b"not claims".to_vec())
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

	/// Hand-built `Sig_structure`, so the tests pin what the ID covers.
	#[test]
	fn is_the_sha512_of_what_the_passkey_signed() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;
			let sign1 = sign1_of(&permit.to_bytes());

			let sig_structure = cbor(&Value::Array(vec![
				Value::Text("Signature1".into()),
				Value::Bytes(sign1.protected.original_data.clone().unwrap()),
				Value::Bytes(vec![]),
				Value::Bytes(sign1.payload.clone().unwrap()),
			]));
			assert_eq!(permit.hash().unwrap(), Hash::sha512(&sig_structure));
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

			assert_ne!(first.hash().unwrap(), second.hash().unwrap());
		});
	}

	#[test]
	fn survives_a_round_trip_through_bytes() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;

			let parsed = Permit::from_bytes(&permit.to_bytes()).unwrap();

			assert_eq!(parsed.hash().unwrap(), permit.hash().unwrap());
		});
	}

	#[test]
	fn does_not_change_with_the_signature() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;
			let mut signature = sign1_of(&permit.to_bytes()).signature;
			signature[0] ^= 1;
			let changed = with_signature(&permit, signature);

			assert_ne!(changed.to_bytes(), permit.to_bytes());
			assert_eq!(changed.hash().unwrap(), permit.hash().unwrap());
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

			assert_ne!(changed.hash().unwrap(), permit.hash().unwrap());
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

			let parsed = Permit::from_bytes(&permit.to_bytes()).unwrap();

			assert_eq!(parsed.to_bytes(), permit.to_bytes());
			assert!(
				parsed
					.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
					.await
					.is_ok()
			);
		});
	}

	#[test]
	fn is_a_tagged_cose_sign1() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;

			let Value::Tag(18, content) = cbor_value(&permit.to_bytes()) else {
				panic!("expected the COSE_Sign1 tag");
			};
			let Value::Array(parts) = *content else {
				panic!("expected an array");
			};
			assert_eq!(parts.len(), 4);
			assert!(matches!(parts[0], Value::Bytes(_)), "protected");
			assert!(matches!(parts[1], Value::Map(_)), "unprotected");
			assert!(matches!(parts[2], Value::Bytes(_)), "payload");
			assert!(matches!(parts[3], Value::Bytes(_)), "signature");
		});
	}

	#[test]
	fn protects_exactly_alg_and_the_permit_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;

			let sign1 = sign1_of(&permit.to_bytes());

			let expected = HeaderBuilder::new()
				.algorithm(SignAlg::CURRENT.to_iana())
				.value(TYP, Value::Text(Typ::PermitV1.as_str().into()))
				.build();
			assert_eq!(sign1.protected.header, expected);
			assert!(sign1.unprotected.is_empty());
		});
	}

	#[test]
	fn holds_the_claims_as_written_out_by_hand() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let permit = permit_by(&crypto, &chain, &a).await;

			let sign1 = sign1_of(&permit.to_bytes());

			assert_eq!(
				sign1.payload.unwrap(),
				claims(&raw_data(&permit)).to_vec().unwrap()
			);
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
			let permit = Permit::from_bytes(&permit.to_bytes()).unwrap();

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
				d.recipient_key = other.recipient_key().unwrap()
			});
			let other_signing =
				with_data(&permit, |d| d.signing_key = other.signing_key().unwrap());

			assert!(!other_ecdh.matches(&keys).unwrap(), "only signing matches");
			assert!(!other_signing.matches(&keys).unwrap(), "only ecdh matches");
		});
	}

	/// Each key's `alg` says what it's for, so swapped keys can't be read at
	/// all.
	#[test]
	fn fails_when_the_permits_keys_are_swapped() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let permit = create(&crypto, &chain, &a, &keys).await.unwrap();
			let mut claims = claims(&raw_data(&permit));
			let signing = cnf_key(&claims);
			let recipient =
				claim_value(&claims, ClaimName::PrivateUse(ECDH_KEY_CLAIM));
			set_claim(&mut claims, cnf(), |v| {
				*v = Value::Map(vec![(Value::from(1), recipient)])
			});
			set_claim(&mut claims, ClaimName::PrivateUse(ECDH_KEY_CLAIM), |v| {
				*v = signing
			});

			let swapped = with_payload(&permit, claims.to_vec().unwrap());

			assert_eq!(code(swapped.matches(&keys)), "invalid_permit");
		});
	}

	#[test]
	fn fails_for_a_permit_whose_key_cant_be_read() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let permit = create(&crypto, &chain, &a, &keys).await.unwrap();
			let mut claims = claims(&raw_data(&permit));
			set_claim(&mut claims, ClaimName::PrivateUse(ECDH_KEY_CLAIM), |v| {
				*v = Value::Bytes(vec![])
			});

			let broken = with_payload(&permit, claims.to_vec().unwrap());

			assert_eq!(code(broken.matches(&keys)), "invalid_permit");
		});
	}

	#[test]
	fn fails_for_claims_that_cant_be_read() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let permit = create(&crypto, &chain, &a, &keys).await.unwrap();

			let broken = with_payload(&permit, b"not claims".to_vec());

			assert_eq!(code(broken.matches(&keys)), "invalid_permit");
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
			let permit = create(&crypto, &chain, &a, &keys).await.unwrap();
			let forged = with_zeroed_signature(&permit);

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
			let (data, step_hash) =
				verify(&crypto, &chain, &permit, &signed.signature, b"wallet")
					.await
					.unwrap();
			assert_eq!(data.credential_id(), &a.id());
			assert_eq!(step_hash, signed.step_hash);
		});
	}

	#[test]
	fn is_a_hash_envelope_naming_the_step_and_the_permit() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;

			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;

			let envelope = sign1_of(&signed.signature);
			let data_hash = Hash::new(b"wallet");
			let expected = HeaderBuilder::new()
				.algorithm(keys.sign_alg().to_iana())
				.value(TYP, Value::Text(Typ::DataV1.as_str().into()))
				.value(STEP_HASH_HEADER, hash_value(&signed.step_hash))
				.value(PERMIT_HASH_HEADER, hash_value(&permit.hash().unwrap()))
				.value(PAYLOAD_HASH_ALG, Value::from(data_hash.cose_alg()))
				.build();
			assert_eq!(envelope.protected.header, expected);
			assert!(envelope.unprotected.is_empty());
			assert_eq!(envelope.payload.as_deref(), Some(data_hash.digest()));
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

			let envelope = sign1_of(&signed.signature);
			assert!(
				verify_sign1(&crypto, &envelope, &keys.signing_key().unwrap())
					.await
					.is_ok()
			);
			assert!(
				verify_sign1(&crypto, &envelope, a.passkey.chain_signing_key())
					.await
					.is_err()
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
				verify(&crypto, &chain, &permit, &signed.signature, b"")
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
				chain.passkey_records().clone(),
				&a.id(),
				chain.head_hash().unwrap(),
			)
			.await
			.unwrap();

			let signed =
				sign_now(&crypto, &reloaded, &keys, &permit, b"wallet").await;

			assert!(
				verify(&crypto, &reloaded, &permit, &signed.signature, b"wallet")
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
			let forged = with_zeroed_signature(&permit);

			let result =
				sign(&crypto, &clock(), &chain, &keys, &forged, b"wallet").await;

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
			let wrong_key = crypto.sign_generate(SignAlg::CURRENT).await.unwrap();
			let forged =
				signed_permit(&crypto, &wrong_key.private, &claims(&raw_data(&permit)))
					.await;

			let result =
				sign(&crypto, &clock(), &chain, &keys, &forged, b"wallet").await;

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

			let (data, _) =
				verify(&crypto, &chain, &permit, &signed.signature, b"wallet")
					.await
					.unwrap();

			assert_eq!(data.credential_id(), &a.id());
			assert_eq!(data.signing_key(), &keys.signing_key().unwrap());
			assert_eq!(data.recipient_key(), &keys.recipient_key().unwrap());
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

			let result =
				verify(&crypto, &chain, &permit, &signed.signature, b"forged").await;

			assert_eq!(code(result), "invalid_signature");
		});
	}

	/// The passkey is still trusted in the later step, so only the signed step
	/// header stops this.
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
			let moved = with_protected_value(
				&signed.signature,
				STEP_HASH_HEADER,
				hash_value(&step_2),
			);

			let result = verify(&crypto, &chain, &permit, &moved, b"wallet").await;
			let original =
				verify(&crypto, &chain, &permit, &signed.signature, b"wallet").await;

			assert_eq!(code(result), "invalid_signature");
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
			assert_ne!(other_permit.hash().unwrap(), permit.hash().unwrap());
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;

			let result =
				verify(&crypto, &chain, &other_permit, &signed.signature, b"wallet")
					.await;

			assert_eq!(code(result), "invalid_permit");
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

			let result =
				verify(&crypto, &chain, &other_permit, &signed.signature, b"wallet")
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
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;
			let mut changed = signed.signature.clone();
			let last = changed.len() - 1;
			changed[last] ^= 1;

			let result = verify(&crypto, &chain, &permit, &changed, b"wallet").await;

			assert_eq!(code(result), "invalid_signature");
		});
	}

	#[test]
	fn rejects_malformed_signatures_inside_the_envelope() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;
			let signature = sign1_of(&signed.signature).signature;
			let malformed = [
				("empty", vec![]),
				("one byte short", signature[..signature.len() - 1].to_vec()),
				("one byte long", [&signature[..], &[0]].concat()),
				("all zeros", vec![0; signature.len()]),
			];

			for (name, signature) in malformed {
				let envelope = with_envelope_signature(&signed.signature, signature);

				let result =
					verify(&crypto, &chain, &permit, &envelope, b"wallet").await;

				assert_eq!(code(result), "invalid_signature", "{name}");
			}
		});
	}

	#[test]
	fn rejects_bytes_that_are_not_an_envelope() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;
			let cases = [
				("empty", vec![]),
				("garbage", b"not an envelope".to_vec()),
				(
					"truncated",
					signed.signature[..signed.signature.len() - 1].to_vec(),
				),
			];

			for (name, bytes) in cases {
				let result = verify(&crypto, &chain, &permit, &bytes, b"wallet").await;

				assert_eq!(code(result), "invalid_input", "{name}");
			}
		});
	}

	#[test]
	fn rejects_an_envelope_missing_the_step_or_the_permit() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let step = chain.head_hash().unwrap();
			let permit_hash = permit.hash().unwrap();
			let cases = [
				(
					"no step",
					vec![(PERMIT_HASH_HEADER, hash_value(&permit_hash))],
				),
				("no permit", vec![(STEP_HASH_HEADER, hash_value(&step))]),
				(
					"step isn't a hash",
					vec![
						(STEP_HASH_HEADER, Value::Bytes(vec![1])),
						(PERMIT_HASH_HEADER, hash_value(&permit_hash)),
					],
				),
				(
					"permit isn't a hash",
					vec![
						(STEP_HASH_HEADER, hash_value(&step)),
						(PERMIT_HASH_HEADER, Value::Text("x".into())),
					],
				),
			];

			for (name, headers) in cases {
				let envelope = create_hash_envelope(
					&crypto,
					keys.sign_alg(),
					Typ::DataV1,
					headers,
					&Hash::new(b"wallet"),
					keys.signing_private_key(),
				)
				.await
				.unwrap();

				let result =
					verify(&crypto, &chain, &permit, &envelope, b"wallet").await;

				assert_eq!(code(result), "invalid_input", "{name}");
			}
		});
	}

	#[test]
	fn rejects_an_envelope_with_another_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let step = chain.head_hash().unwrap();

			for typ in [Typ::StepV1, Typ::PermitV1, Typ::PrivateKeyV1] {
				let envelope = create_hash_envelope(
					&crypto,
					keys.sign_alg(),
					typ,
					hash_headers(&step, &permit.hash().unwrap()),
					&Hash::new(b"wallet"),
					keys.signing_private_key(),
				)
				.await
				.unwrap();

				let result =
					verify(&crypto, &chain, &permit, &envelope, b"wallet").await;

				assert_eq!(code(result), "invalid_input", "{typ:?}");
			}
		});
	}

	/// Data written by a newer client says an update is needed.
	#[test]
	fn rejects_an_envelope_from_another_version_as_an_unsupported_version() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let signed = sign_now(&crypto, &chain, &keys, &permit, b"wallet").await;
			let newer = with_protected_value(
				&signed.signature,
				TYP,
				Value::Text(Typ::DataV1.as_str().replace("v=1", "v=2")),
			);

			let result = verify(&crypto, &chain, &permit, &newer, b"wallet").await;

			assert_eq!(code(result), "unsupported_version");
		});
	}

	#[test]
	fn accepts_an_envelope_hashed_with_sha384() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let step = chain.head_hash().unwrap();
			let envelope = create_hash_envelope(
				&crypto,
				keys.sign_alg(),
				Typ::DataV1,
				hash_headers(&step, &permit.hash().unwrap()),
				&Hash::sha384(b"wallet"),
				keys.signing_private_key(),
			)
			.await
			.unwrap();

			let result = verify(&crypto, &chain, &permit, &envelope, b"wallet").await;

			assert!(result.is_ok());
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
			let other = crypto.sign_generate(SignAlg::CURRENT).await.unwrap();
			let envelope = envelope_by(
				&crypto,
				&other.private,
				&step,
				&permit.hash().unwrap(),
				b"wallet",
			)
			.await;

			let result = verify(&crypto, &chain, &permit, &envelope, b"wallet").await;

			assert_eq!(code(result), "invalid_signature");
		});
	}

	#[test]
	fn rejects_a_permit_passed_as_a_data_signature() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (_, permit) = session(&crypto, &chain, &a).await;
			let payload = sign1_of(&permit.to_bytes()).payload.unwrap();

			let result =
				verify(&crypto, &chain, &permit, &permit.to_bytes(), &payload).await;

			assert_eq!(code(result), "invalid_input");
		});
	}

	/// The envelope is genuine, made with the session key under the forged
	/// permit's hash. Only the permit check stops it.
	#[test]
	fn rejects_a_forged_permit_even_with_a_matching_envelope() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;
			let forged = with_zeroed_signature(&permit);
			let envelope = envelope_by(
				&crypto,
				keys.signing_private_key(),
				&chain.head_hash().unwrap(),
				&forged.hash().unwrap(),
				b"wallet",
			)
			.await;

			let result = verify(&crypto, &chain, &forged, &envelope, b"wallet").await;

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
			let envelope = envelope_by(
				&crypto,
				keys.signing_private_key(),
				&Hash::sha512(b"elsewhere"),
				&permit.hash().unwrap(),
				b"wallet",
			)
			.await;

			let result = verify(&crypto, &chain, &permit, &envelope, b"wallet").await;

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
			let under_step_3 = envelope_by(
				&crypto,
				keys.signing_private_key(),
				&chain.head_hash().unwrap(),
				&permit.hash().unwrap(),
				b"wallet",
			)
			.await;

			let then =
				verify(&crypto, &chain, &permit, &signed.signature, b"wallet").await;
			let now =
				verify(&crypto, &chain, &permit, &under_step_3, b"wallet").await;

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
			let envelope = envelope_by(
				&crypto,
				keys.signing_private_key(),
				&step_1,
				&permit.hash().unwrap(),
				b"wallet",
			)
			.await;

			let result = verify(&crypto, &chain, &permit, &envelope, b"wallet").await;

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
			let envelope = envelope_by(
				&crypto,
				keys.signing_private_key(),
				&chain.head_hash().unwrap(),
				&expired.hash().unwrap(),
				b"wallet",
			)
			.await;

			let result =
				verify(&crypto, &chain, &expired, &envelope, b"wallet").await;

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
				chain.passkey_records().clone(),
				&a.id(),
				chain.head_hash().unwrap(),
			)
			.await
			.unwrap();

			let result =
				verify(&crypto, &reloaded, &permit, &signed.signature, b"wallet").await;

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

	/// `typ` carries the version, so a permit from another version says so.
	#[test]
	fn rejects_another_version_as_an_unsupported_version() {
		pollster::block_on(async {
			let crypto = crypto();
			let typ = Typ::PermitV1.as_str();
			for (name, version) in [("v=2", "v=2"), ("v=0", "v=0")] {
				let bytes = raw_sign1(
					&crypto,
					HeaderBuilder::new()
						.algorithm(SignAlg::CURRENT.to_iana())
						.value(TYP, Value::Text(typ.replace("v=1", version)))
						.build(),
					Header::default(),
				)
				.await;

				assert_eq!(
					code(Permit::from_bytes(&bytes)),
					"unsupported_version",
					"{name}"
				);
			}
		});
	}

	#[test]
	fn rejects_a_typ_that_isnt_a_permit_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let typ = Typ::PermitV1.as_str();
			let cases = [
				("no version", Value::Text(typ.replace("; v=1", ""))),
				("v=1 with a trailing space", Value::Text(format!("{typ} "))),
				("data typ", Value::Text(Typ::DataV1.as_str().into())),
				("not text", Value::from(1)),
			];

			for (name, typ) in cases {
				let bytes = raw_sign1(
					&crypto,
					HeaderBuilder::new()
						.algorithm(SignAlg::CURRENT.to_iana())
						.value(TYP, typ)
						.build(),
					Header::default(),
				)
				.await;

				assert_eq!(
					code(Permit::from_bytes(&bytes)),
					"invalid_permit",
					"{name}"
				);
			}
		});
	}

	#[test]
	fn rejects_a_missing_typ_or_one_only_in_the_unprotected_header() {
		pollster::block_on(async {
			let crypto = crypto();
			let alg_only = || {
				HeaderBuilder::new()
					.algorithm(SignAlg::CURRENT.to_iana())
					.build()
			};
			let typ_header = HeaderBuilder::new()
				.value(TYP, Value::Text(Typ::PermitV1.as_str().into()))
				.build();

			let missing = raw_sign1(&crypto, alg_only(), Header::default()).await;
			let unprotected = raw_sign1(&crypto, alg_only(), typ_header).await;

			assert_eq!(code(Permit::from_bytes(&missing)), "invalid_permit");
			assert_eq!(code(Permit::from_bytes(&unprotected)), "invalid_permit");
		});
	}
}

mod session_keys_decrypt {
	use super::*;

	#[test]
	fn opens_what_was_encrypted_for_the_session() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let mine = keys.recipient_key().unwrap();
			let bytes = encrypt_for(&crypto, &[(&b"me"[..], &mine)]).await;

			let plaintext = keys.decrypt(&crypto, &bytes, b"me", AAD).await.unwrap();

			assert_eq!(plaintext, PLAINTEXT);
		});
	}

	#[test]
	fn opens_after_a_round_trip_through_bytes() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let mine = keys.recipient_key().unwrap();
			let bytes = encrypt_for(&crypto, &[(&b"me"[..], &mine)]).await;
			let restored = Keys::from_bytes(&crypto, &keys.to_bytes().unwrap())
				.await
				.unwrap();

			let plaintext =
				restored.decrypt(&crypto, &bytes, b"me", AAD).await.unwrap();

			assert_eq!(plaintext, PLAINTEXT);
		});
	}

	#[test]
	fn opens_only_its_own_entry() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let other = Keys::generate(&crypto).await.unwrap();
			let mine = keys.recipient_key().unwrap();
			let others = other.recipient_key().unwrap();
			let bytes =
				encrypt_for(&crypto, &[(&b"me"[..], &mine), (&b"other"[..], &others)])
					.await;

			let mine = keys.decrypt(&crypto, &bytes, b"me", AAD).await;
			let theirs = keys.decrypt(&crypto, &bytes, b"other", AAD).await;

			assert_eq!(mine.unwrap(), PLAINTEXT);
			assert_eq!(code(theirs), "invalid_input");
		});
	}

	#[test]
	fn refuses_an_entry_made_for_another_session_under_its_kid() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let other = Keys::generate(&crypto).await.unwrap();
			let others = other.recipient_key().unwrap();
			let bytes = encrypt_for(&crypto, &[(&b"me"[..], &others)]).await;

			let result = keys.decrypt(&crypto, &bytes, b"me", AAD).await;

			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn refuses_a_kid_with_no_entry() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let mine = keys.recipient_key().unwrap();
			let bytes = encrypt_for(&crypto, &[(&b"me"[..], &mine)]).await;

			let result = keys.decrypt(&crypto, &bytes, b"someone else", AAD).await;

			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn refuses_other_external_aad() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let mine = keys.recipient_key().unwrap();
			let bytes = encrypt_for(&crypto, &[(&b"me"[..], &mine)]).await;

			let result = keys.decrypt(&crypto, &bytes, b"me", b"other header").await;

			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn refuses_another_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let mine = keys.recipient_key().unwrap();
			let bytes =
				encrypt_with_typ(&crypto, Typ::PrivateKeyV1, &[(&b"me"[..], &mine)])
					.await;

			let result = keys.decrypt(&crypto, &bytes, b"me", AAD).await;

			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn refuses_bytes_that_are_not_an_encrypted_object() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();

			for bytes in [&b""[..], b"garbage"] {
				let result = keys.decrypt(&crypto, bytes, b"me", AAD).await;
				assert_eq!(code(result), "invalid_input");
			}
		});
	}

	/// An object from a newer client says an update is needed.
	#[test]
	fn refuses_another_version_as_an_unsupported_version() {
		pollster::block_on(async {
			let crypto = crypto();
			let keys = Keys::generate(&crypto).await.unwrap();
			let mine = keys.recipient_key().unwrap();
			let bytes = encrypt_for(&crypto, &[(&b"me"[..], &mine)]).await;
			let mut object = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
			let mut header = object.protected.header.clone();
			header.rest = vec![(
				Label::Int(TYP),
				Value::Text(Typ::EncryptedV1.as_str().replace("v=1", "v=2")),
			)];
			object.protected = ProtectedHeader {
				original_data: None,
				header,
			};

			let result = keys
				.decrypt(&crypto, &object.to_tagged_vec().unwrap(), b"me", AAD)
				.await;

			assert_eq!(code(result), "unsupported_version");
		});
	}

	#[test]
	fn the_permit_key_is_the_one_that_opens() {
		// Writers encrypt to the ECDH key in the permit, not to anything local.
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
			let kid = permit_kid(&permit);
			let bytes =
				encrypt_for(&crypto, &[(&kid[..], data.recipient_key())]).await;

			let plaintext = keys.decrypt(&crypto, &bytes, &kid, AAD).await.unwrap();

			assert_eq!(plaintext, PLAINTEXT);
		});
	}
}

mod encrypt_for_account_recipients {
	use super::*;

	#[test]
	fn encrypts_for_every_passkey_in_the_last_step() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let c = member(&crypto, 3).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			add(&crypto, &mut chain, &a, &b).await;
			add(&crypto, &mut chain, &b, &c).await;

			let bytes = encrypt_now(&crypto, &chain, &[]).await.unwrap();

			assert_eq!(kids(&bytes), sorted(vec![a.id(), b.id(), c.id()]));
			for m in [&a, &b, &c] {
				assert_eq!(open_as_passkey(&crypto, &bytes, m).await, PLAINTEXT);
			}
		});
	}

	#[test]
	fn a_passkey_cannot_open_another_passkeys_entry() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let b = member(&crypto, 2).await;
			let mut chain = chain_started_by(&crypto, &a).await;
			add(&crypto, &mut chain, &a, &b).await;
			let bytes = encrypt_now(&crypto, &chain, &[]).await.unwrap();
			let mut entries = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
			// a's and b's kids swapped, so b's decrypt finds a's entry. The kid is
			// bound into HPKE's key schedule, and b's key isn't a's either.
			for entry in &mut entries.recipients {
				let header = &mut entry.protected.header;
				header.key_id = if header.key_id == a.id() {
					b.id()
				} else {
					a.id()
				};
				entry.protected.original_data = None;
			}

			let result = b
				.unlocked
				.decrypt(&crypto, &entries.to_tagged_vec().unwrap(), AAD)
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

			let bytes = encrypt_now(&crypto, &chain, &[]).await.unwrap();

			assert_eq!(kids(&bytes), vec![a.id()]);
			assert!(b.unlocked.decrypt(&crypto, &bytes, AAD).await.is_err());
		});
	}

	#[test]
	fn encrypts_for_every_valid_session() {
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

			let bytes = encrypt_now(&crypto, &chain, &permits).await.unwrap();

			let mut expected = vec![a.id(), b.id()];
			expected.extend(permits.iter().map(permit_kid));
			assert_eq!(kids(&bytes), sorted(expected));
			for (keys, permit) in &sessions {
				assert_eq!(
					open_as_session(&crypto, &bytes, keys, permit).await,
					PLAINTEXT
				);
			}
		});
	}

	#[test]
	fn a_session_cannot_open_another_sessions_entry() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, _) = session(&crypto, &chain, &a).await;
			let (_, other_permit) = session(&crypto, &chain, &a).await;

			let bytes = encrypt_now(&crypto, &chain, &[copy(&other_permit)])
				.await
				.unwrap();

			let result = keys
				.decrypt(&crypto, &bytes, &permit_kid(&other_permit), AAD)
				.await;
			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn a_session_left_out_cannot_open_it() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;

			let bytes = encrypt_now(&crypto, &chain, &[]).await.unwrap();

			let result = keys
				.decrypt(&crypto, &bytes, &permit_kid(&permit), AAD)
				.await;
			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn encrypts_with_no_permits() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;

			let bytes = encrypt_now(&crypto, &chain, &[]).await.unwrap();

			assert_eq!(kids(&bytes), vec![a.id()]);
		});
	}

	#[test]
	fn keeps_a_permit_in_its_last_second() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (_, permit) = session(&crypto, &chain, &a).await;
			let kid = permit_kid(&permit);

			let bytes = encrypt_at(&crypto, EXPIRES_AT, &chain, &[permit])
				.await
				.unwrap();

			assert_eq!(kids(&bytes), sorted(vec![a.id(), kid]));
		});
	}

	#[test]
	fn skips_an_expired_permit() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (_, permit) = session(&crypto, &chain, &a).await;

			let bytes = encrypt_at(&crypto, EXPIRES_AT + 1, &chain, &[permit])
				.await
				.unwrap();

			assert_eq!(kids(&bytes), vec![a.id()]);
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
			let backend = crypto.ecdh_generate(Curve::CURRENT).await.unwrap();
			let swapped = with_data(&permit, |data| {
				data.recipient_key = recipient_key_of(backend.public);
			});

			let bytes = encrypt_now(&crypto, &chain, &[swapped]).await.unwrap();

			assert_eq!(kids(&bytes), vec![a.id()]);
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

			let bytes = encrypt_at(&crypto, EXPIRES_AT + 1, &chain, &[extended])
				.await
				.unwrap();

			assert_eq!(kids(&bytes), vec![a.id()]);
		});
	}

	#[test]
	fn skips_a_permit_signed_with_another_key_under_a_trusted_id() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let forged = forged_permit(&crypto, &a.id()).await;

			let bytes = encrypt_now(&crypto, &chain, &[forged]).await.unwrap();

			assert_eq!(kids(&bytes), vec![a.id()]);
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

			let bytes = encrypt_now(&crypto, &chain, &[permit]).await.unwrap();

			assert_eq!(kids(&bytes), vec![a.id()]);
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

			let bytes = encrypt_now(&crypto, &chain, &[permit]).await.unwrap();

			assert_eq!(kids(&bytes), vec![a.id()]);
		});
	}

	#[test]
	fn skips_a_permit_whose_claims_cant_be_read() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (_, permit) = session(&crypto, &chain, &a).await;
			let unreadable = with_payload(&permit, b"not claims".to_vec());

			let bytes = encrypt_now(&crypto, &chain, &[unreadable]).await.unwrap();

			assert_eq!(kids(&bytes), vec![a.id()]);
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
			let expected =
				sorted(vec![a.id(), permit_kid(&first), permit_kid(&second)]);

			let bytes =
				encrypt_now(&crypto, &chain, &[forged, first, expired, second])
					.await
					.unwrap();

			assert_eq!(kids(&bytes), expected);
		});
	}

	#[test]
	fn refuses_a_chain_with_rejected_steps() {
		pollster::block_on(async {
			let crypto = crypto();
			let (chain, _) = chain_with_a_rejected_step(&crypto).await;

			let result = encrypt_now(&crypto, &chain, &[]).await;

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
				chain.passkey_records().clone(),
				&a.id(),
				chain.head_hash().unwrap(),
			)
			.await
			.unwrap();

			let bytes = encrypt_now(&crypto, &reloaded, &[copy(&permit)])
				.await
				.unwrap();

			assert_eq!(kids(&bytes), sorted(vec![a.id(), permit_kid(&permit)]));
			assert_eq!(open_as_passkey(&crypto, &bytes, &a).await, PLAINTEXT);
			assert_eq!(
				open_as_session(&crypto, &bytes, &keys, &permit).await,
				PLAINTEXT
			);
		});
	}

	#[test]
	fn is_an_encrypted_object_with_the_encrypted_typ() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;

			let bytes = encrypt_now(&crypto, &chain, &[]).await.unwrap();

			let expected = HeaderBuilder::new()
				.algorithm(EncryptAlg::CURRENT.to_iana())
				.value(TYP, Value::Text(Typ::EncryptedV1.as_str().into()))
				.build();
			let object = CoseEncrypt::from_tagged_slice(&bytes).unwrap();
			assert_eq!(object.protected.header, expected);
		});
	}

	#[test]
	fn is_bound_to_the_external_aad() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;

			let bytes = encrypt_now(&crypto, &chain, &[copy(&permit)])
				.await
				.unwrap();

			let result = keys
				.decrypt(&crypto, &bytes, &permit_kid(&permit), b"other header")
				.await;
			assert_eq!(code(result), "invalid_input");
		});
	}

	#[test]
	fn uses_fresh_throwaway_keys_each_call() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;

			let first = encrypt_now(&crypto, &chain, &[]).await.unwrap();
			let second = encrypt_now(&crypto, &chain, &[]).await.unwrap();

			assert_ne!(encapsulated_keys(&first), encapsulated_keys(&second));
		});
	}

	#[test]
	fn the_throwaway_keys_are_not_a_recipients_key() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (keys, permit) = session(&crypto, &chain, &a).await;

			let bytes = encrypt_now(&crypto, &chain, &[permit]).await.unwrap();

			let encapsulated = encapsulated_keys(&bytes);
			assert_eq!(encapsulated.len(), 2);
			assert!(
				!encapsulated
					.contains(&a.passkey.recipient_key().public().bytes().to_vec())
			);
			assert!(
				!encapsulated.contains(&recipient_public(&keys).bytes().to_vec())
			);
		});
	}

	#[test]
	fn never_contains_the_plaintext() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let (_, permit) = session(&crypto, &chain, &a).await;

			let bytes = encrypt_now(&crypto, &chain, &[permit]).await.unwrap();

			assert!(!contains(&bytes, PLAINTEXT));
		});
	}
}

mod permit_claims {
	use super::*;

	#[test]
	fn accepts_the_claims_as_written_out_by_hand() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();

			let permit = permit_signed_by(&crypto, &a, &claims_for(&a, &keys)).await;

			let data = permit
				.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
				.await
				.unwrap();
			assert_eq!(data.credential_id(), &a.id());
			assert_eq!(data.expires_at(), EXPIRES_AT);
			assert!(permit.matches(&keys).unwrap());
		});
	}

	/// The passkey really signed these, so only the claim checks stop them.
	#[test]
	fn refuses_claims_a_permit_never_has() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let cases: Vec<ClaimsSetCase> = vec![
				("sub", Box::new(|c| c.subject = Some("x".into()))),
				("aud", Box::new(|c| c.audience = Some("x".into()))),
				(
					"nbf",
					Box::new(|c| c.not_before = Some(Timestamp::WholeSeconds(0))),
				),
				(
					"iat",
					Box::new(|c| c.issued_at = Some(Timestamp::WholeSeconds(0))),
				),
				("cti", Box::new(|c| c.cwt_id = Some(vec![1]))),
				(
					"unknown private claim",
					Box::new(|c| {
						c.rest.push((ClaimName::PrivateUse(-65538), Value::from(1)))
					}),
				),
				(
					"unknown text claim",
					Box::new(|c| {
						c.rest.push((ClaimName::Text("x".into()), Value::from(1)))
					}),
				),
			];

			for (name, change) in cases {
				let mut claims = claims_for(&a, &keys);
				change(&mut claims);
				let permit = permit_signed_by(&crypto, &a, &claims).await;

				let result = permit
					.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
					.await;

				assert_eq!(code(result), "invalid_permit", "{name}");
			}
		});
	}

	#[test]
	fn refuses_missing_claims() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let cases: Vec<ClaimsSetCase> = vec![
				("iss", Box::new(|c| c.issuer = None)),
				("exp", Box::new(|c| c.expiration_time = None)),
				("cnf", Box::new(|c| c.rest.retain(|(n, _)| *n != cnf()))),
				(
					"ECDH key",
					Box::new(|c| {
						c.rest
							.retain(|(n, _)| *n != ClaimName::PrivateUse(ECDH_KEY_CLAIM))
					}),
				),
			];

			for (name, change) in cases {
				let mut claims = claims_for(&a, &keys);
				change(&mut claims);
				let permit = permit_signed_by(&crypto, &a, &claims).await;

				let result = permit
					.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
					.await;

				assert_eq!(code(result), "invalid_permit", "{name}");
			}
		});
	}

	#[test]
	fn refuses_malformed_claims() {
		pollster::block_on(async {
			let crypto = crypto();
			let a = member(&crypto, 1).await;
			let chain = chain_started_by(&crypto, &a).await;
			let keys = Keys::generate(&crypto).await.unwrap();
			let cases: Vec<ClaimsSetCase> = vec![
				(
					"iss isn't base64url",
					Box::new(|c| c.issuer = Some("not base64url!".into())),
				),
				(
					"exp isn't whole seconds",
					Box::new(|c| {
						c.expiration_time = Some(Timestamp::FractionalSeconds(1.5))
					}),
				),
				(
					"exp is negative",
					Box::new(|c| c.expiration_time = Some(Timestamp::WholeSeconds(-1))),
				),
				(
					"cnf isn't a map",
					Box::new(|c| set_claim(c, cnf(), |v| *v = Value::from(1))),
				),
				(
					"cnf key isn't under 1",
					Box::new(|c| {
						set_claim(c, cnf(), |v| {
							let Value::Map(entries) = v else {
								unreachable!()
							};
							entries[0].0 = Value::from(2);
						})
					}),
				),
				(
					"cnf holds two entries",
					Box::new(|c| {
						set_claim(c, cnf(), |v| {
							let Value::Map(entries) = v else {
								unreachable!()
							};
							let key = entries[0].1.clone();
							entries.push((Value::from(2), key));
						})
					}),
				),
				(
					"ECDH key isn't a COSE_Key",
					Box::new(|c| {
						set_claim(c, ClaimName::PrivateUse(ECDH_KEY_CLAIM), |v| {
							*v = Value::Bytes(vec![4; 65])
						})
					}),
				),
				(
					"signing key without an alg",
					Box::new(|c| {
						set_claim(c, cnf(), |v| {
							let Value::Map(entries) = v else {
								unreachable!()
							};
							entries[0].1 =
								with_key_alg(entries[0].1.clone(), |k| k.alg = None);
						})
					}),
				),
				(
					"ECDH key without an alg",
					Box::new(|c| {
						set_claim(c, ClaimName::PrivateUse(ECDH_KEY_CLAIM), |v| {
							*v = with_key_alg(v.clone(), |k| k.alg = None)
						})
					}),
				),
				(
					"ECDH key with an alg that isn't allowed",
					Box::new(|c| {
						set_claim(c, ClaimName::PrivateUse(ECDH_KEY_CLAIM), |v| {
							*v = with_key_alg(v.clone(), |k| {
								k.alg =
									Some(Algorithm::Assigned(iana::Algorithm::ECDH_ES_HKDF_256))
							})
						})
					}),
				),
				(
					"cnf holds the ECDH key",
					Box::new(|c| {
						let ecdh = claim_value(c, ClaimName::PrivateUse(ECDH_KEY_CLAIM));
						set_claim(c, cnf(), |v| {
							*v = Value::Map(vec![(Value::from(1), ecdh)])
						})
					}),
				),
				(
					"ECDH claim holds the signing key",
					Box::new(|c| {
						let signing = cnf_key(c);
						set_claim(c, ClaimName::PrivateUse(ECDH_KEY_CLAIM), |v| {
							*v = signing
						})
					}),
				),
				// TODO: comes back once we allow a second curve
				// (
				// 	"signing alg on a key of another curve",
				// 	Box::new(|c| {
				// 		let ecdh = claim_value(c, ClaimName::PrivateUse(ECDH_KEY_CLAIM));
				// 		let wrong_curve = with_key_alg(ecdh, |k| {
				// 			k.alg = Some(Algorithm::Assigned(SignAlg::CURRENT.to_iana()))
				// 		});
				// 		set_claim(c, cnf(), |v| {
				// 			*v = Value::Map(vec![(Value::from(1), wrong_curve)])
				// 		})
				// 	}),
				// ),
			];

			for (name, change) in cases {
				let mut claims = claims_for(&a, &keys);
				change(&mut claims);
				let permit = permit_signed_by(&crypto, &a, &claims).await;

				let result = permit
					.verify_self(&crypto, &chain, &chain.head_hash().unwrap())
					.await;

				assert_eq!(code(result), "invalid_permit", "{name}");
			}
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
	let (chain, _, _) = create_chain(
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
	let (step, record) = create_next_step_adding_passkey(
		crypto,
		chain,
		new.passkey.clone(),
		by.unlocked.signer().clone(),
		new.unlocked.signer().clone(),
	)
	.await
	.unwrap();
	chain
		.append(crypto, step, PasskeyRecords::from(vec![record]))
		.await
		.unwrap();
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
	chain
		.append(crypto, step, PasskeyRecords::default())
		.await
		.unwrap();
}

/// A chain started by A, where a step adding B is accepted and a competing
/// step adding C (also on step 1) is rejected.
async fn chain_with_a_rejected_step(crypto: &TestCrypto) -> (Chain, Member) {
	let a = member(crypto, 1).await;
	let b = member(crypto, 2).await;
	let c = member(crypto, 3).await;
	let chain = chain_started_by(crypto, &a).await;
	let (adding_b, b_record) = create_next_step_adding_passkey(
		crypto,
		&chain,
		b.passkey.clone(),
		a.unlocked.signer().clone(),
		b.unlocked.signer().clone(),
	)
	.await
	.unwrap();
	let (adding_c, c_record) = create_next_step_adding_passkey(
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
	let mut records = chain.passkey_records().clone();
	records.push(b_record);
	records.push(c_record);

	let loaded = load_chain(
		crypto,
		steps,
		records,
		&a.id(),
		a.passkey.chain_signing_key(),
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

/// A data signature envelope made by hand, so tests can name any step and
/// permit.
async fn envelope_by(
	crypto: &TestCrypto,
	private_key: &[u8],
	step: &Hash,
	permit_hash: &Hash,
	data: &[u8],
) -> Vec<u8> {
	create_hash_envelope(
		crypto,
		SignAlg::CURRENT,
		Typ::DataV1,
		hash_headers(step, permit_hash),
		&Hash::new(data),
		private_key,
	)
	.await
	.unwrap()
}

fn hash_headers(step: &Hash, permit_hash: &Hash) -> Vec<(i64, Value)> {
	vec![
		(STEP_HASH_HEADER, hash_value(step)),
		(PERMIT_HASH_HEADER, hash_value(permit_hash)),
	]
}

/// A hash as a header value: the CBOR `[alg, digest]` array.
fn hash_value(hash: &Hash) -> Value {
	Value::serialized(hash).unwrap()
}

/// `envelope` with one protected header value replaced, keeping the old
/// signature.
fn with_protected_value(envelope: &[u8], label: i64, value: Value) -> Vec<u8> {
	let mut sign1 = sign1_of(envelope);
	let mut header = sign1.protected.header.clone();
	let (_, slot) = header
		.rest
		.iter_mut()
		.find(|(l, _)| *l == Label::Int(label))
		.expect("no such header");
	*slot = value;
	sign1.protected = ProtectedHeader {
		original_data: None,
		header,
	};
	sign1.to_tagged_vec().unwrap()
}

fn with_envelope_signature(envelope: &[u8], signature: Vec<u8>) -> Vec<u8> {
	let mut sign1 = sign1_of(envelope);
	sign1.signature = signature;
	sign1.to_tagged_vec().unwrap()
}

/// Same wire format as `Keys`, with public fields for tampering.
#[derive(Serialize, Deserialize)]
struct RawKeys {
	sign_alg: SignAlg,
	curve: Curve,
	recipient_alg: KeyAgreementAlg,
	signing_public_key: PublicKey,
	#[serde(with = "serde_bytes")]
	signing_private_key: Vec<u8>,
	recipient_public_key: PublicKey,
	#[serde(with = "serde_bytes")]
	recipient_private_key: Vec<u8>,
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

/// What a permit says, with public fields for tampering.
struct RawPermitData {
	credential_id: Vec<u8>,
	signing_key: SigningKey,
	recipient_key: RecipientKey,
	expires_at: u64,
}

fn raw_data(permit: &Permit) -> RawPermitData {
	let data = permit.data().unwrap();
	RawPermitData {
		credential_id: data.credential_id().clone(),
		signing_key: data.signing_key().clone(),
		recipient_key: data.recipient_key().clone(),
		expires_at: data.expires_at(),
	}
}

/// A permit's claims, written out by hand so the tests pin the format.
fn claims(data: &RawPermitData) -> ClaimsSet {
	ClaimsSetBuilder::new()
		.issuer(URL_SAFE_NO_PAD.encode(&data.credential_id))
		.expiration_time(Timestamp::WholeSeconds(data.expires_at as i64))
		.claim(
			iana::CwtClaimName::Cnf,
			Value::Map(vec![(Value::from(1), cose_key_value(&data.signing_key))]),
		)
		.private_claim(ECDH_KEY_CLAIM, cose_key_value(&data.recipient_key))
		.build()
}

/// The claims `signer` would write for `keys`.
fn claims_for(signer: &Member, keys: &Keys) -> ClaimsSet {
	claims(&RawPermitData {
		credential_id: signer.id(),
		signing_key: keys.signing_key().unwrap(),
		recipient_key: keys.recipient_key().unwrap(),
		expires_at: EXPIRES_AT,
	})
}

fn cnf() -> ClaimName {
	ClaimName::Assigned(iana::CwtClaimName::Cnf)
}

fn claim_value(claims: &ClaimsSet, name: ClaimName) -> Value {
	claims
		.rest
		.iter()
		.find(|(n, _)| *n == name)
		.map(|(_, v)| v.clone())
		.expect("no such claim")
}

/// The `COSE_Key` inside `cnf`.
fn cnf_key(claims: &ClaimsSet) -> Value {
	let Value::Map(entries) = claim_value(claims, cnf()) else {
		panic!("cnf isn't a map");
	};
	entries[0].1.clone()
}

fn set_claim(
	claims: &mut ClaimsSet,
	name: ClaimName,
	change: impl FnOnce(&mut Value),
) {
	let (_, value) = claims
		.rest
		.iter_mut()
		.find(|(n, _)| *n == name)
		.expect("no such claim");
	change(value);
}

/// `key` as a `COSE_Key` value, with its `alg` changed by `change`.
fn with_key_alg(key: Value, change: impl FnOnce(&mut CoseKey)) -> Value {
	let mut key = CoseKey::from_cbor_value(key).unwrap();
	change(&mut key);
	key.to_cbor_value().unwrap()
}

fn cose_key_value<K: Key>(key: &K) -> Value {
	to_cose_key(key).unwrap().to_cbor_value().unwrap()
}

fn recipient_key_of(public: Vec<u8>) -> RecipientKey {
	RecipientKey::new(
		PublicKey::Ec2(Curve::CURRENT, public),
		KeyAgreementAlg::CURRENT,
	)
	.unwrap()
}

fn sign1_of(bytes: &[u8]) -> CoseSign1 {
	CoseSign1::from_tagged_slice(bytes).unwrap()
}

/// `permit` with its data changed by `change`, keeping the old signature.
fn with_data(
	permit: &Permit,
	change: impl FnOnce(&mut RawPermitData),
) -> Permit {
	let mut data = raw_data(permit);
	change(&mut data);
	with_payload(permit, claims(&data).to_vec().unwrap())
}

/// `permit` with another payload, keeping the old signature.
fn with_payload(permit: &Permit, payload: Vec<u8>) -> Permit {
	let mut sign1 = sign1_of(&permit.to_bytes());
	sign1.payload = Some(payload);
	Permit::from_bytes(&sign1.to_tagged_vec().unwrap()).unwrap()
}

fn with_signature(permit: &Permit, signature: Vec<u8>) -> Permit {
	let mut sign1 = sign1_of(&permit.to_bytes());
	sign1.signature = signature;
	Permit::from_bytes(&sign1.to_tagged_vec().unwrap()).unwrap()
}

/// A forgery that's still the right shape.
fn with_zeroed_signature(permit: &Permit) -> Permit {
	let length = sign1_of(&permit.to_bytes()).signature.len();
	with_signature(permit, vec![0; length])
}

/// A permit with `claims`, signed by any key.
async fn signed_permit(
	crypto: &TestCrypto,
	private_key: &[u8],
	claims: &ClaimsSet,
) -> Permit {
	let bytes = create_sign1(
		crypto,
		SignAlg::CURRENT,
		Typ::PermitV1,
		vec![],
		claims.clone().to_vec().unwrap(),
		private_key,
	)
	.await
	.unwrap();
	Permit::from_bytes(&bytes).unwrap()
}

/// A permit with `claims`, really signed by `signer`'s passkey, so only the
/// claim checks can stop it.
async fn permit_signed_by(
	crypto: &TestCrypto,
	signer: &Member,
	claims: &ClaimsSet,
) -> Permit {
	let bytes = signer
		.unlocked
		.signer()
		.sign_permit(crypto, claims.clone().to_vec().unwrap())
		.await
		.unwrap();
	Permit::from_bytes(&bytes).unwrap()
}

/// A `COSE_Sign1` with whatever headers it's given and empty claims, signed
/// by a throwaway key, so tests can make permits `create` never would.
async fn raw_sign1(
	crypto: &TestCrypto,
	protected: Header,
	unprotected: Header,
) -> Vec<u8> {
	let key = crypto.sign_generate(SignAlg::CURRENT).await.unwrap();
	let mut sign1 = CoseSign1Builder::new()
		.protected(protected)
		.unprotected(unprotected)
		.payload(ClaimsSet::default().to_vec().unwrap())
		.build();
	sign1.signature = crypto
		.sign(SignAlg::CURRENT, &key.private, &sign1.tbs_data(&[]))
		.await
		.unwrap();
	sign1.to_tagged_vec().unwrap()
}

fn cbor(value: &Value) -> Vec<u8> {
	let mut bytes = Vec::new();
	ciborium::into_writer(value, &mut bytes).unwrap();
	bytes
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

/// Encrypts `PLAINTEXT` for `recipients`, as (kid, key) pairs.
async fn encrypt_for(
	crypto: &TestCrypto,
	recipients: &[(&[u8], &RecipientKey)],
) -> Vec<u8> {
	encrypt_with_typ(crypto, Typ::EncryptedV1, recipients).await
}

async fn encrypt_with_typ(
	crypto: &TestCrypto,
	typ: Typ,
	recipients: &[(&[u8], &RecipientKey)],
) -> Vec<u8> {
	let recipients: Vec<Recipient> = recipients
		.iter()
		.map(|&(kid, key)| Recipient { kid, key })
		.collect();
	encrypt(
		crypto,
		EncryptAlg::CURRENT,
		typ,
		&recipients,
		PLAINTEXT,
		AAD,
	)
	.await
	.unwrap()
}

/// Encrypts `PLAINTEXT` for the account at the test clock's time.
async fn encrypt_now(
	crypto: &TestCrypto,
	chain: &Chain,
	permits: &[Permit],
) -> Result<Vec<u8>, Error> {
	encrypt_at(crypto, NOW, chain, permits).await
}

/// Encrypts `PLAINTEXT` for the account at `now`.
async fn encrypt_at(
	crypto: &TestCrypto,
	now: u64,
	chain: &Chain,
	permits: &[Permit],
) -> Result<Vec<u8>, Error> {
	encrypt_for_account_recipients(
		crypto,
		&TestClock(now),
		chain,
		permits,
		PLAINTEXT,
		AAD,
	)
	.await
}

/// The kid of every recipient entry, sorted.
fn kids(bytes: &[u8]) -> Vec<Vec<u8>> {
	let object = CoseEncrypt::from_tagged_slice(bytes).unwrap();
	sorted(
		object
			.recipients
			.iter()
			.map(|r| r.protected.header.key_id.clone())
			.collect(),
	)
}

/// A session's entry is tagged with its permit hash, as CBOR bytes.
fn permit_kid(permit: &Permit) -> Vec<u8> {
	permit.hash().unwrap().to_bytes().unwrap()
}

/// The encapsulated key (HPKE's throwaway public key) in every recipient
/// entry.
fn encapsulated_keys(bytes: &[u8]) -> Vec<Vec<u8>> {
	let object = CoseEncrypt::from_tagged_slice(bytes).unwrap();
	object
		.recipients
		.iter()
		.map(|r| {
			let (_, value) = r
				.unprotected
				.rest
				.iter()
				.find(|(l, _)| *l == Label::Int(ENCAPSULATED_KEY))
				.unwrap();
			value.as_bytes().unwrap().clone()
		})
		.collect()
}

async fn open_as_passkey(
	crypto: &TestCrypto,
	bytes: &[u8],
	member: &Member,
) -> Vec<u8> {
	member.unlocked.decrypt(crypto, bytes, AAD).await.unwrap()
}

async fn open_as_session(
	crypto: &TestCrypto,
	bytes: &[u8],
	keys: &Keys,
	permit: &Permit,
) -> Vec<u8> {
	keys
		.decrypt(crypto, bytes, &permit_kid(permit), AAD)
		.await
		.unwrap()
}

fn curve_of(key: &PublicKey) -> Curve {
	match key {
		PublicKey::Ec2(curve, _) => *curve,
	}
}

fn sorted(mut ids: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
	ids.sort();
	ids
}

fn permits_of(sessions: &[(Keys, Permit)]) -> Vec<Permit> {
	sessions.iter().map(|(_, permit)| copy(permit)).collect()
}

/// `Permit` isn't `Clone`; a byte round trip gives an identical one.
fn copy(permit: &Permit) -> Permit {
	Permit::from_bytes(&permit.to_bytes()).unwrap()
}

/// A well-formed permit naming `credential_id`, signed by a key that isn't
/// that passkey's.
async fn forged_permit(crypto: &TestCrypto, credential_id: &[u8]) -> Permit {
	let session = Keys::generate(crypto).await.unwrap();
	let stranger = crypto.sign_generate(SignAlg::CURRENT).await.unwrap();
	let claims = claims(&RawPermitData {
		credential_id: credential_id.to_vec(),
		signing_key: session.signing_key().unwrap(),
		recipient_key: session.recipient_key().unwrap(),
		expires_at: EXPIRES_AT,
	});
	signed_permit(crypto, &stranger.private, &claims).await
}

fn signing_public(keys: &Keys) -> PublicKey {
	keys.signing_key().unwrap().public().clone()
}

fn recipient_public(keys: &Keys) -> PublicKey {
	keys.recipient_key().unwrap().public().clone()
}
