use siros_wallet_private_data::session_keys::{
	Error,
	keys::Keys,
	permit::{Permit, PermitData},
	signature::{sign, verify},
};
use siros_wallet_private_data_crypto::RustCrypto;

use crate::{
	clock::UniffiClock, errors::UniffiError,
	trusted_passkey_chain::TrustedPasskeyChain,
};

/// Never changed after it's made, so it needs no lock to be shared.
#[derive(uniffi::Object)]
pub struct SessionKeys {
	inner: Keys,
}

#[uniffi::export]
impl SessionKeys {
	/// Generate new session signing and ECDH key pairs.
	#[uniffi::constructor]
	pub fn generate() -> Result<Self, UniffiError> {
		let crypto = RustCrypto;

		pollster::block_on(async {
			let keys = Keys::generate(&crypto).await?;
			Ok(Self { inner: keys })
		})
	}

	/// Refuses anything that would let a stale or untrusted session write.
	pub fn sign_data(
		&self,
		chain: &TrustedPasskeyChain,
		permit: &SessionPermit,
		data: Vec<u8>,
	) -> Result<DataSignature, UniffiError> {
		let crypto = RustCrypto;
		let clock = UniffiClock;
		let chain = chain.chain()?;

		pollster::block_on(async {
			let signature =
				sign(&crypto, &clock, &chain, &self.inner, &permit.inner, &data)
					.await?;

			Ok(DataSignature {
				signature: signature.signature,
				step_hash: signature.step_hash.to_vec(),
			})
		})
	}

	/// Lets a reloaded tab open data without a passkey,
	/// the private key stays here.
	pub fn unwrap_key(
		&self,
		ephemeral_public: Vec<u8>,
		wrapped_key: Vec<u8>,
	) -> Result<Vec<u8>, UniffiError> {
		let crypto = RustCrypto;

		pollster::block_on(async {
			let unwrapped_key = self
				.inner
				.unwrap_key(&crypto, &ephemeral_public, &wrapped_key)
				.await?;

			Ok(unwrapped_key)
		})
	}

	/// The session's signing key.
	pub fn signing_public_key(&self) -> Vec<u8> {
		self.inner.signing_public_key().to_vec()
	}

	/// The session's ECDH key.
	pub fn ecdh_public_key(&self) -> Vec<u8> {
		self.inner.ecdh_public_key().to_vec()
	}

	/// Serialize the session keys. Useful for storage.
	pub fn to_bytes(&self) -> Result<Vec<u8>, UniffiError> {
		Ok(self.inner.to_bytes()?)
	}

	/// Checks the private keys match, so a broken store fails here.
	#[uniffi::constructor]
	pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, UniffiError> {
		let crypto = RustCrypto;

		pollster::block_on(async {
			let keys = Keys::from_bytes(&crypto, &bytes).await?;
			Ok(Self { inner: keys })
		})
	}
}

/// Never changed after it's made, so it needs no lock to be shared.
#[derive(uniffi::Object)]
pub struct SessionPermit {
	inner: Permit,
}

#[uniffi::export]
impl SessionPermit {
	/// Needs a chain from a passkey login: the passkey's chain key signs it.
	#[uniffi::constructor]
	pub fn create(
		chain: &TrustedPasskeyChain,
		keys: &SessionKeys,
		valid_for_secs: u64,
	) -> Result<Self, UniffiError> {
		let crypto = RustCrypto;
		let clock = UniffiClock;
		let inner = chain.chain()?;
		let signer = chain.chain_signer()?;

		pollster::block_on(async {
			let permit = Permit::create(
				&crypto,
				&clock,
				&inner,
				signer,
				&keys.inner,
				valid_for_secs,
			)
			.await?;

			Ok(Self { inner: permit })
		})
	}

	/// Ignores expiry, so old objects keep working.
	pub fn verify_self(
		&self,
		chain: &TrustedPasskeyChain,
		step_hash: Vec<u8>,
	) -> Result<SessionPermitData, UniffiError> {
		let crypto = RustCrypto;
		let chain = chain.chain()?;
		let step_hash = <[u8; 32]>::try_from(step_hash.as_slice())
			.map_err(|_| Error::InvalidInput("step hash must be 32 bytes"))?;

		pollster::block_on(async {
			let data = self.inner.verify_self(&crypto, &chain, &step_hash).await?;

			Ok(SessionPermitData { inner: data })
		})
	}

	/// Ignores expiry, so old objects keep working. Callers must still refuse an
	/// object naming an older step than one they've accepted.
	pub fn verify_data(
		&self,
		chain: &TrustedPasskeyChain,
		step_hash: Vec<u8>,
		data: Vec<u8>,
		signature: Vec<u8>,
	) -> Result<SessionPermitData, UniffiError> {
		let crypto = RustCrypto;
		let chain = chain.chain()?;
		let step_hash = <[u8; 32]>::try_from(step_hash.as_slice())
			.map_err(|_| Error::InvalidInput("step hash must be 32 bytes"))?;

		pollster::block_on(async {
			let result =
				verify(&crypto, &chain, &self.inner, &step_hash, &data, &signature)
					.await?;

			Ok(SessionPermitData { inner: result })
		})
	}

	/// The permit's ID. Leaves out the signature, which can change without the
	/// key.
	pub fn hash(&self) -> Vec<u8> {
		self.inner.hash().to_vec()
	}

	/// Doesn't check the signature: use `verify_self` too.
	pub fn matches(&self, keys: &SessionKeys) -> Result<bool, UniffiError> {
		Ok(self.inner.matches(&keys.inner)?)
	}

	/// To CBOR bytes for storage and transport.
	pub fn to_bytes(&self) -> Result<Vec<u8>, UniffiError> {
		Ok(self.inner.to_bytes()?)
	}

	/// Unpack from CBOR bytes for use.
	#[uniffi::constructor]
	pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, UniffiError> {
		let inner = Permit::from_bytes(&bytes)?;

		Ok(Self { inner })
	}
}

/// Only trust it once `verify_self` returned it. Never changed, so it needs no
/// lock.
#[derive(uniffi::Object)]
pub struct SessionPermitData {
	inner: PermitData,
}

#[uniffi::export]
impl SessionPermitData {
	/// The passkey that signed the permit.
	pub fn credential_id(&self) -> Vec<u8> {
		self.inner.credential_id().to_vec()
	}

	/// The session's public signing key.
	pub fn signing_public_key(&self) -> Vec<u8> {
		self.inner.signing_public_key().to_vec()
	}

	/// The session's public ECDH key.
	pub fn ecdh_public_key(&self) -> Vec<u8> {
		self.inner.ecdh_public_key().to_vec()
	}

	/// Unix time in seconds after which writers stop using the permit.
	pub fn expires_at(&self) -> u64 {
		self.inner.expires_at()
	}
}

/// Carries the step, since readers check the signature against it.
#[derive(uniffi::Record)]
pub struct DataSignature {
	pub signature: Vec<u8>,
	pub step_hash: Vec<u8>,
}

#[cfg(test)]
mod tests {
	use std::time::{SystemTime, UNIX_EPOCH};

	use siros_wallet_private_data::deps::crypto::Crypto;
	use siros_wallet_private_data::encryption::wrap_key;

	use super::*;

	const ALICE: &[u8] = b"alice-credential";
	const BOB: &[u8] = b"bob-credential";
	const PRF_INPUT: &[u8] = &[1; 32];
	const ALICE_PRF_OUTPUT: &[u8] = &[2; 32];
	const BOB_PRF_OUTPUT: &[u8] = &[3; 32];
	const DAY: u64 = 24 * 60 * 60;
	const CONTENT_KEY: [u8; 32] = [5; 32];

	#[test]
	fn keys_round_trip_through_bytes() {
		let keys = SessionKeys::generate().unwrap();

		let loaded = SessionKeys::from_bytes(keys.to_bytes().unwrap()).unwrap();

		assert_eq!(loaded.signing_public_key(), keys.signing_public_key());
		assert_eq!(loaded.ecdh_public_key(), keys.ecdh_public_key());
		assert_eq!(loaded.to_bytes().unwrap(), keys.to_bytes().unwrap());
	}

	#[test]
	fn keys_from_garbage_are_invalid_keys() {
		assert_eq!(
			error_code(SessionKeys::from_bytes(b"not keys".to_vec())),
			"invalid_keys"
		);
	}

	#[test]
	fn a_permit_verifies_against_the_chain_it_was_made_for() {
		let chain = alice_chain();
		let keys = SessionKeys::generate().unwrap();
		let permit = SessionPermit::create(&chain, &keys, DAY).unwrap();

		let data = permit
			.verify_self(&chain, chain.head_hash().unwrap())
			.unwrap();

		assert_eq!(data.credential_id(), ALICE.to_vec());
		assert_eq!(data.signing_public_key(), keys.signing_public_key());
		assert_eq!(data.ecdh_public_key(), keys.ecdh_public_key());
	}

	#[test]
	fn a_permit_expires_valid_for_seconds_from_now() {
		let chain = alice_chain();
		let keys = SessionKeys::generate().unwrap();

		let before = now();
		let permit = SessionPermit::create(&chain, &keys, DAY).unwrap();
		let after = now();

		let expires_at = permit
			.verify_self(&chain, chain.head_hash().unwrap())
			.unwrap()
			.expires_at();
		assert!(
			(before + DAY..=after + DAY).contains(&expires_at),
			"{expires_at} isn't a day after {before}..={after}",
		);
	}

	#[test]
	fn a_huge_validity_saturates_instead_of_wrapping() {
		let chain = alice_chain();
		let keys = SessionKeys::generate().unwrap();

		let permit = SessionPermit::create(&chain, &keys, u64::MAX).unwrap();

		let expires_at = permit
			.verify_self(&chain, chain.head_hash().unwrap())
			.unwrap()
			.expires_at();
		assert_eq!(expires_at, u64::MAX);
	}

	#[test]
	fn a_reloaded_chain_cannot_create_a_permit() {
		let chain = alice_chain();
		let reloaded = TrustedPasskeyChain::reload(
			chain.steps().unwrap(),
			ALICE.to_vec(),
			chain.head_hash().unwrap(),
		)
		.unwrap();
		let keys = SessionKeys::generate().unwrap();

		let result = SessionPermit::create(&reloaded, &keys, DAY);

		assert_eq!(error_code(result), "unlock_failed");
	}

	#[test]
	fn a_reloaded_chain_still_verifies_a_permit() {
		let chain = alice_chain();
		let keys = SessionKeys::generate().unwrap();
		let permit = SessionPermit::create(&chain, &keys, DAY).unwrap();
		let reloaded = TrustedPasskeyChain::reload(
			chain.steps().unwrap(),
			ALICE.to_vec(),
			chain.head_hash().unwrap(),
		)
		.unwrap();

		assert!(
			permit
				.verify_self(&reloaded, reloaded.head_hash().unwrap())
				.is_ok()
		);
	}

	#[test]
	fn a_permit_from_another_chain_does_not_verify() {
		let chain = alice_chain();
		let other = alice_chain();
		let keys = SessionKeys::generate().unwrap();
		let permit = SessionPermit::create(&other, &keys, DAY).unwrap();

		let result = permit.verify_self(&chain, chain.head_hash().unwrap());

		assert_eq!(error_code(result), "invalid_permit");
	}

	#[test]
	fn verify_rejects_a_step_hash_of_the_wrong_length() {
		let chain = alice_chain();
		let keys = SessionKeys::generate().unwrap();
		let permit = SessionPermit::create(&chain, &keys, DAY).unwrap();

		for length in [0, 31, 33] {
			let result = permit.verify_self(&chain, vec![0; length]);
			assert_eq!(error_code(result), "invalid_input", "{length} bytes");
		}
	}

	#[test]
	fn verify_rejects_a_step_that_is_not_in_the_chain() {
		let chain = alice_chain();
		let keys = SessionKeys::generate().unwrap();
		let permit = SessionPermit::create(&chain, &keys, DAY).unwrap();

		let result = permit.verify_self(&chain, vec![0; 32]);

		assert_eq!(error_code(result), "invalid_permit");
	}

	#[test]
	fn matches_only_the_keys_it_was_made_for() {
		let chain = alice_chain();
		let keys = SessionKeys::generate().unwrap();
		let other = SessionKeys::generate().unwrap();
		let permit = SessionPermit::create(&chain, &keys, DAY).unwrap();

		assert!(permit.matches(&keys).unwrap());
		assert!(!permit.matches(&other).unwrap());
	}

	#[test]
	fn matches_after_both_round_trip_through_bytes() {
		let chain = alice_chain();
		let keys = SessionKeys::generate().unwrap();
		let permit = SessionPermit::create(&chain, &keys, DAY).unwrap();

		let keys = SessionKeys::from_bytes(keys.to_bytes().unwrap()).unwrap();
		let permit = SessionPermit::from_bytes(permit.to_bytes().unwrap()).unwrap();

		assert!(permit.matches(&keys).unwrap());
	}

	#[test]
	fn a_permit_round_trips_through_bytes() {
		let chain = alice_chain();
		let keys = SessionKeys::generate().unwrap();
		let permit = SessionPermit::create(&chain, &keys, DAY).unwrap();

		let loaded = SessionPermit::from_bytes(permit.to_bytes().unwrap()).unwrap();

		assert_eq!(loaded.to_bytes().unwrap(), permit.to_bytes().unwrap());
		assert_eq!(loaded.hash(), permit.hash());
		assert!(
			loaded
				.verify_self(&chain, chain.head_hash().unwrap())
				.is_ok()
		);
	}

	#[test]
	fn the_hash_is_32_bytes_and_differs_per_permit() {
		let chain = alice_chain();
		let first =
			SessionPermit::create(&chain, &SessionKeys::generate().unwrap(), DAY)
				.unwrap();
		let second =
			SessionPermit::create(&chain, &SessionKeys::generate().unwrap(), DAY)
				.unwrap();

		assert_eq!(first.hash().len(), 32);
		assert_ne!(first.hash(), second.hash());
	}

	#[test]
	fn a_permit_from_garbage_is_an_invalid_permit() {
		assert_eq!(
			error_code(SessionPermit::from_bytes(b"not a permit".to_vec())),
			"invalid_permit"
		);
	}

	#[test]
	fn keys_bytes_are_not_a_permit_and_permit_bytes_are_not_keys() {
		let chain = alice_chain();
		let keys = SessionKeys::generate().unwrap();
		let permit = SessionPermit::create(&chain, &keys, DAY).unwrap();

		assert_eq!(
			error_code(SessionPermit::from_bytes(keys.to_bytes().unwrap())),
			"invalid_permit"
		);
		assert_eq!(
			error_code(SessionKeys::from_bytes(permit.to_bytes().unwrap())),
			"invalid_keys"
		);
	}

	#[test]
	fn signed_data_verifies_and_names_the_signing_passkey() {
		let chain = alice_chain();
		let (keys, permit) = session(&chain);

		let signed = keys.sign_data(&chain, &permit, b"wallet".to_vec()).unwrap();

		assert_eq!(signed.step_hash, chain.head_hash().unwrap());
		let data = permit
			.verify_data(
				&chain,
				signed.step_hash,
				b"wallet".to_vec(),
				signed.signature,
			)
			.unwrap();
		assert_eq!(data.credential_id(), ALICE.to_vec());
		assert_eq!(data.signing_public_key(), keys.signing_public_key());
	}

	#[test]
	fn signs_and_verifies_after_a_reload_without_a_passkey() {
		let chain = alice_chain();
		let (keys, permit) = session(&chain);
		let keys = SessionKeys::from_bytes(keys.to_bytes().unwrap()).unwrap();
		let permit = SessionPermit::from_bytes(permit.to_bytes().unwrap()).unwrap();
		let reloaded = TrustedPasskeyChain::reload(
			chain.steps().unwrap(),
			ALICE.to_vec(),
			chain.head_hash().unwrap(),
		)
		.unwrap();

		let signed = keys
			.sign_data(&reloaded, &permit, b"wallet".to_vec())
			.unwrap();

		assert!(
			permit
				.verify_data(
					&reloaded,
					signed.step_hash,
					b"wallet".to_vec(),
					signed.signature
				)
				.is_ok()
		);
	}

	#[test]
	fn verify_data_rejects_changed_data() {
		let chain = alice_chain();
		let (keys, permit) = session(&chain);
		let signed = keys.sign_data(&chain, &permit, b"wallet".to_vec()).unwrap();

		let result = permit.verify_data(
			&chain,
			signed.step_hash,
			b"forged".to_vec(),
			signed.signature,
		);

		assert_eq!(error_code(result), "invalid_signature");
	}

	#[test]
	fn verify_data_rejects_a_changed_signature() {
		let chain = alice_chain();
		let (keys, permit) = session(&chain);
		let signed = keys.sign_data(&chain, &permit, b"wallet".to_vec()).unwrap();
		let mut changed = signed.signature;
		changed[0] ^= 1;

		let result =
			permit.verify_data(&chain, signed.step_hash, b"wallet".to_vec(), changed);

		assert_eq!(error_code(result), "invalid_signature");
	}

	#[test]
	fn verify_data_rejects_another_sessions_permit() {
		let chain = alice_chain();
		let (keys, permit) = session(&chain);
		let (_, other_permit) = session(&chain);
		let signed = keys.sign_data(&chain, &permit, b"wallet".to_vec()).unwrap();

		let result = other_permit.verify_data(
			&chain,
			signed.step_hash,
			b"wallet".to_vec(),
			signed.signature,
		);

		assert_eq!(error_code(result), "invalid_signature");
	}

	#[test]
	fn verify_data_rejects_a_step_hash_of_the_wrong_length() {
		let chain = alice_chain();
		let (keys, permit) = session(&chain);
		let signed = keys.sign_data(&chain, &permit, b"wallet".to_vec()).unwrap();

		for length in [0, 31, 33] {
			let result = permit.verify_data(
				&chain,
				vec![0; length],
				b"wallet".to_vec(),
				signed.signature.clone(),
			);
			assert_eq!(error_code(result), "invalid_input", "{length} bytes");
		}
	}

	#[test]
	fn verify_data_rejects_a_step_that_is_not_in_the_chain() {
		let chain = alice_chain();
		let (keys, permit) = session(&chain);
		let signed = keys.sign_data(&chain, &permit, b"wallet".to_vec()).unwrap();

		let result = permit.verify_data(
			&chain,
			vec![0; 32],
			b"wallet".to_vec(),
			signed.signature,
		);

		assert_eq!(error_code(result), "invalid_permit");
	}

	#[test]
	fn sign_data_refuses_a_permit_for_other_keys() {
		let chain = alice_chain();
		let (_, permit) = session(&chain);
		let other = SessionKeys::generate().unwrap();

		let result = other.sign_data(&chain, &permit, b"wallet".to_vec());

		assert_eq!(error_code(result), "invalid_permit");
	}

	#[test]
	fn sign_data_refuses_a_permit_from_another_chain() {
		let chain = alice_chain();
		let other_chain = alice_chain();
		let (keys, permit) = session(&other_chain);

		let result = keys.sign_data(&chain, &permit, b"wallet".to_vec());

		assert_eq!(error_code(result), "invalid_permit");
	}

	#[test]
	fn sign_data_refuses_once_the_passkey_was_removed() {
		let chain = alice_and_bob_chain();
		let bob = TrustedPasskeyChain::load(
			chain.steps().unwrap(),
			BOB.to_vec(),
			BOB_PRF_OUTPUT.to_vec(),
			None,
		)
		.unwrap();
		let (keys, permit) = session(&bob);
		let step = chain
			.create_next_step_removing_passkey(BOB.to_vec())
			.unwrap();
		chain.append(step.clone()).unwrap();
		bob.append(step).unwrap();

		let result = keys.sign_data(&bob, &permit, b"wallet".to_vec());

		assert_eq!(error_code(result), "passkey_not_trusted");
	}

	#[test]
	fn a_removed_passkeys_old_signature_still_verifies() {
		let chain = alice_and_bob_chain();
		let bob = TrustedPasskeyChain::load(
			chain.steps().unwrap(),
			BOB.to_vec(),
			BOB_PRF_OUTPUT.to_vec(),
			None,
		)
		.unwrap();
		let (keys, permit) = session(&bob);
		let signed = keys.sign_data(&bob, &permit, b"wallet".to_vec()).unwrap();
		let step = chain
			.create_next_step_removing_passkey(BOB.to_vec())
			.unwrap();
		chain.append(step).unwrap();

		assert!(
			permit
				.verify_data(
					&chain,
					signed.step_hash,
					b"wallet".to_vec(),
					signed.signature
				)
				.is_ok()
		);
	}

	#[test]
	fn unwraps_a_key_wrapped_for_the_permit() {
		let chain = alice_chain();
		let (keys, permit) = session(&chain);
		let data = permit
			.verify_self(&chain, chain.head_hash().unwrap())
			.unwrap();
		let (ephemeral, wrapped) = wrap_for(&data.ecdh_public_key(), &CONTENT_KEY);

		assert_eq!(keys.unwrap_key(ephemeral, wrapped).unwrap(), CONTENT_KEY);
	}

	#[test]
	fn unwraps_after_a_reload_from_bytes() {
		let chain = alice_chain();
		let (keys, _) = session(&chain);
		let (ephemeral, wrapped) = wrap_for(&keys.ecdh_public_key(), &CONTENT_KEY);
		let restored = SessionKeys::from_bytes(keys.to_bytes().unwrap()).unwrap();

		assert_eq!(restored.unwrap_key(ephemeral, wrapped).unwrap(), CONTENT_KEY);
	}

	#[test]
	fn unwrap_refuses_a_key_wrapped_for_another_session() {
		let chain = alice_chain();
		let (keys, _) = session(&chain);
		let (other, _) = session(&chain);
		let (ephemeral, wrapped) = wrap_for(&other.ecdh_public_key(), &CONTENT_KEY);

		assert_eq!(
			error_code(keys.unwrap_key(ephemeral, wrapped)),
			"invalid_input"
		);
	}

	#[test]
	fn unwrap_refuses_a_changed_wrapped_key() {
		let chain = alice_chain();
		let (keys, _) = session(&chain);
		let (ephemeral, mut wrapped) =
			wrap_for(&keys.ecdh_public_key(), &CONTENT_KEY);
		wrapped[0] ^= 1;

		assert_eq!(
			error_code(keys.unwrap_key(ephemeral, wrapped)),
			"invalid_input"
		);
	}

	#[test]
	fn unwrap_refuses_a_broken_ephemeral_public_key() {
		let chain = alice_chain();
		let (keys, _) = session(&chain);
		let (_, wrapped) = wrap_for(&keys.ecdh_public_key(), &CONTENT_KEY);

		assert_eq!(
			error_code(keys.unwrap_key(vec![4; 65], wrapped)),
			"invalid_input"
		);
	}

	fn alice_chain() -> TrustedPasskeyChain {
		TrustedPasskeyChain::create(
			ALICE.to_vec(),
			PRF_INPUT.to_vec(),
			ALICE_PRF_OUTPUT.to_vec(),
		)
		.unwrap()
	}

	fn alice_and_bob_chain() -> TrustedPasskeyChain {
		let chain = alice_chain();
		let step = chain
			.create_next_step_adding_passkey(
				BOB.to_vec(),
				PRF_INPUT.to_vec(),
				BOB_PRF_OUTPUT.to_vec(),
			)
			.unwrap();
		chain.append(step).unwrap();
		chain
	}

	/// A day-long session for `chain`'s passkey.
	fn session(chain: &TrustedPasskeyChain) -> (SessionKeys, SessionPermit) {
		let keys = SessionKeys::generate().unwrap();
		let permit = SessionPermit::create(chain, &keys, DAY).unwrap();
		(keys, permit)
	}

	fn now() -> u64 {
		SystemTime::now()
			.duration_since(UNIX_EPOCH)
			.unwrap()
			.as_secs()
	}

	fn error_code<T>(result: Result<T, UniffiError>) -> String {
		match result {
			Ok(_) => panic!("expected an error"),
			Err(UniffiError::Failed { code, .. }) => code,
		}
	}

	/// Wraps `key` for `recipient` the way wallet-frontend does: with a fresh
	/// throwaway key pair. Returns its public half and the wrapped key.
	fn wrap_for(recipient: &[u8], key: &[u8]) -> (Vec<u8>, Vec<u8>) {
		pollster::block_on(async {
			let ephemeral = RustCrypto.ecdh_generate().await.unwrap();
			let wrapped = wrap_key(&RustCrypto, recipient, &ephemeral.private, key)
				.await
				.unwrap();
			(ephemeral.public, wrapped)
		})
	}
}
