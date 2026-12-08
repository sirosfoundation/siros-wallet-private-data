use siros_wallet_private_data::{
	cose::keys::Key,
	hash::Hash,
	session_keys::{
		Error,
		keys::Keys,
		permit::{Permit, PermitData},
		recipients,
		signature::{sign, verify},
	},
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
				step_hash: signature.step_hash.to_bytes().map_err(Error::from)?,
			})
		})
	}

	/// Decrypt data that was locked for this session's key.
	pub fn decrypt(
		&self,
		bytes: Vec<u8>,
		kid: Vec<u8>,
		external_aad: Vec<u8>,
	) -> Result<Vec<u8>, UniffiError> {
		let crypto = RustCrypto;

		pollster::block_on(async {
			let res = self
				.inner
				.decrypt(&crypto, &bytes, &kid, &external_aad)
				.await?;
			Ok(res)
		})
	}

	/// The session's signing key.
	pub fn signing_key(&self) -> Result<Vec<u8>, UniffiError> {
		Ok(self.inner.signing_key()?.public().bytes().to_vec())
	}

	/// The session's recipient key.
	pub fn recipient_key(&self) -> Result<Vec<u8>, UniffiError> {
		Ok(self.inner.recipient_key()?.public().bytes().to_vec())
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
		let step_hash = Hash::from_bytes(&step_hash)
			.map_err(|_| Error::InvalidInput("invalid step hash"))?;

		pollster::block_on(async {
			let data = self.inner.verify_self(&crypto, &chain, &step_hash).await?;

			Ok(SessionPermitData {
				inner: data,
				step_hash,
			})
		})
	}

	/// Ignores expiry, so old objects keep working. Callers must still refuse an
	/// object naming an older step than one they've accepted.
	pub fn verify_data(
		&self,
		chain: &TrustedPasskeyChain,
		data: Vec<u8>,
		signature: Vec<u8>,
	) -> Result<SessionPermitData, UniffiError> {
		let crypto = RustCrypto;
		let chain = chain.chain()?;

		pollster::block_on(async {
			let (permit_data, step_hash) =
				verify(&crypto, &chain, &self.inner, &signature, &data).await?;

			Ok(SessionPermitData {
				inner: permit_data,
				step_hash,
			})
		})
	}

	/// The permit's ID. Leaves out the signature, which can change without the
	/// key.
	pub fn hash(&self) -> Result<Vec<u8>, UniffiError> {
		Ok(self.inner.hash()?.to_bytes().map_err(Error::from)?)
	}

	/// Doesn't check the signature: use `verify_self` too.
	pub fn matches(&self, keys: &SessionKeys) -> Result<bool, UniffiError> {
		Ok(self.inner.matches(&keys.inner)?)
	}

	/// To CBOR bytes for storage and transport.
	pub fn to_bytes(&self) -> Vec<u8> {
		self.inner.to_bytes()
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
	step_hash: Hash,
}

#[uniffi::export]
impl SessionPermitData {
	/// The passkey that signed the permit.
	pub fn credential_id(&self) -> Vec<u8> {
		self.inner.credential_id().to_vec()
	}
	pub fn step_hash(&self) -> Result<Vec<u8>, UniffiError> {
		Ok(self.step_hash.to_bytes().map_err(Error::from)?.to_vec())
	}

	/// The session's public signing key.
	pub fn public_signing_key(&self) -> Vec<u8> {
		self.inner.signing_key().public().bytes().to_vec()
	}

	/// The session's public recipient key.
	pub fn public_recipient_key(&self) -> Vec<u8> {
		self.inner.recipient_key().public().bytes().to_vec()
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

/// Wraps the content key for every passkey in the last step
/// and every valid permit. Invalid permits are skipped: the backend's
/// list may hold stale or forged ones.
#[uniffi::export]
pub fn wrap_key_for_account_recipients(
	chain: &TrustedPasskeyChain,
	permits: Vec<Vec<u8>>,
	content_key: Vec<u8>,
) -> Result<WrappedKeys, UniffiError> {
	let crypto = RustCrypto;
	let clock = UniffiClock;

	let permits: Vec<Permit> = permits
		.iter()
		.filter_map(|bytes| Permit::from_bytes(bytes).ok())
		.collect();

	pollster::block_on(async {
		let chain = chain.chain()?;

		let res = recipients::wrap_key_for_account_recipients(
			&crypto,
			&clock,
			&chain,
			permits.as_slice(),
			content_key.as_slice(),
		)
		.await?;

		let wrapped_passkeys = res
			.wrapped_passkeys
			.into_iter()
			.map(|passkey| WrappedPasskey {
				credential_id: passkey.credential_id,
				wrapped_key: passkey.wrapped_key,
			})
			.collect::<Vec<_>>();

		let wrapped_permits = res
			.wrapped_permits
			.into_iter()
			.map(|permit| {
				Ok(WrappedPermit {
					permit_hash: permit.permit_hash.to_bytes().map_err(Error::from)?,
					wrapped_key: permit.wrapped_key,
				})
			})
			.collect::<Result<Vec<_>, UniffiError>>()?;

		Ok(WrappedKeys {
			ephemeral_public_key: res.ephemeral_public_key,
			wrapped_passkeys,
			wrapped_permits,
		})
	})
}

#[derive(uniffi::Record)]
pub struct WrappedKeys {
	pub ephemeral_public_key: Vec<u8>,
	pub wrapped_passkeys: Vec<WrappedPasskey>,
	pub wrapped_permits: Vec<WrappedPermit>,
}

#[derive(uniffi::Record)]
pub struct WrappedPasskey {
	pub credential_id: Vec<u8>,
	pub wrapped_key: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct WrappedPermit {
	pub permit_hash: Vec<u8>,
	pub wrapped_key: Vec<u8>,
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
	fn verify_rejects_an_invalid_step_hash() {
		let chain = alice_chain();
		let keys = SessionKeys::generate().unwrap();
		let permit = SessionPermit::create(&chain, &keys, DAY).unwrap();

		for (name, step_hash) in invalid_hashes() {
			let result = permit.verify_self(&chain, step_hash);
			assert_eq!(error_code(result), "invalid_input", "{name}");
		}
	}

	#[test]
	fn verify_rejects_a_step_that_is_not_in_the_chain() {
		let chain = alice_chain();
		let keys = SessionKeys::generate().unwrap();
		let permit = SessionPermit::create(&chain, &keys, DAY).unwrap();

		let result = permit.verify_self(&chain, elsewhere());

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
		assert_eq!(loaded.hash().unwrap(), permit.hash().unwrap());
		assert!(
			loaded
				.verify_self(&chain, chain.head_hash().unwrap())
				.is_ok()
		);
	}

	#[test]
	fn the_hash_is_a_sha512_pair_and_differs_per_permit() {
		let chain = alice_chain();
		let first =
			SessionPermit::create(&chain, &SessionKeys::generate().unwrap(), DAY)
				.unwrap();
		let second =
			SessionPermit::create(&chain, &SessionKeys::generate().unwrap(), DAY)
				.unwrap();

		let hash = Hash::from_bytes(&first.hash().unwrap()).unwrap();
		assert!(matches!(hash, Hash::Sha512(_)));
		assert_ne!(first.hash().unwrap(), second.hash().unwrap());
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
	fn verify_data_rejects_an_invalid_step_hash() {
		let chain = alice_chain();
		let (keys, permit) = session(&chain);
		let signed = keys.sign_data(&chain, &permit, b"wallet".to_vec()).unwrap();

		for (name, step_hash) in invalid_hashes() {
			let result = permit.verify_data(
				&chain,
				step_hash,
				b"wallet".to_vec(),
				signed.signature.clone(),
			);
			assert_eq!(error_code(result), "invalid_input", "{name}");
		}
	}

	#[test]
	fn verify_data_rejects_a_step_that_is_not_in_the_chain() {
		let chain = alice_chain();
		let (keys, permit) = session(&chain);
		let signed = keys.sign_data(&chain, &permit, b"wallet".to_vec()).unwrap();

		let result = permit.verify_data(
			&chain,
			elsewhere(),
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

		assert_eq!(
			restored.unwrap_key(ephemeral, wrapped).unwrap(),
			CONTENT_KEY
		);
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

	#[test]
	fn wrap_gives_every_trusted_passkey_an_entry_it_can_unwrap() {
		let chain = alice_and_bob_chain();
		let bob = load_as_bob(&chain);

		let wrapped = wrap_now(&chain, vec![]).unwrap();

		assert_eq!(passkey_ids(&wrapped), vec![ALICE.to_vec(), BOB.to_vec()]);
		assert_eq!(unwrap_as_passkey(&chain, &wrapped, ALICE), CONTENT_KEY);
		assert_eq!(unwrap_as_passkey(&bob, &wrapped, BOB), CONTENT_KEY);
	}

	#[test]
	fn wrap_gives_every_valid_session_an_entry_it_can_unwrap() {
		let chain = alice_and_bob_chain();
		let bob = load_as_bob(&chain);
		let sessions = [session(&chain), session(&chain), session(&bob)];
		let permits = sessions
			.iter()
			.map(|(_, p)| p.to_bytes().unwrap())
			.collect();

		let wrapped = wrap_now(&chain, permits).unwrap();

		assert_eq!(wrapped.wrapped_permits.len(), 3);
		for (keys, permit) in &sessions {
			assert_eq!(unwrap_as_session(&wrapped, keys, permit), CONTENT_KEY);
		}
	}

	#[test]
	fn wrap_entries_only_open_for_their_own_recipient() {
		let chain = alice_and_bob_chain();
		let bob = load_as_bob(&chain);
		let (keys, permit) = session(&chain);
		let (other_keys, _) = session(&chain);

		let wrapped = wrap_now(&chain, vec![permit.to_bytes().unwrap()]).unwrap();

		assert_eq!(
			error_code(bob.unwrap_key(
				wrapped.ephemeral_public_key.clone(),
				passkey_entry(&wrapped, ALICE)
			)),
			"invalid_input"
		);
		assert_eq!(
			error_code(other_keys.unwrap_key(
				wrapped.ephemeral_public_key.clone(),
				permit_entry(&wrapped, &permit.hash().unwrap())
			)),
			"invalid_input"
		);
		assert_eq!(unwrap_as_session(&wrapped, &keys, &permit), CONTENT_KEY);
	}

	#[test]
	fn wrap_skips_bytes_that_are_not_a_permit() {
		let chain = alice_chain();
		let (_, permit) = session(&chain);

		let wrapped = wrap_now(
			&chain,
			vec![b"not a permit".to_vec(), vec![], permit.to_bytes().unwrap()],
		)
		.unwrap();

		assert_eq!(permit_hashes(&wrapped), vec![permit.hash().unwrap()]);
	}

	#[test]
	fn wrap_skips_a_permit_from_another_chain() {
		let chain = alice_chain();
		let other_chain = alice_chain();
		let (_, permit) = session(&other_chain);

		let wrapped = wrap_now(&chain, vec![permit.to_bytes().unwrap()]).unwrap();

		assert!(wrapped.wrapped_permits.is_empty());
	}

	#[test]
	fn wrap_leaves_out_a_removed_passkey_and_its_sessions() {
		let chain = alice_and_bob_chain();
		let bob = load_as_bob(&chain);
		let (_, bobs_permit) = session(&bob);
		let step = chain
			.create_next_step_removing_passkey(BOB.to_vec())
			.unwrap();
		chain.append(step).unwrap();

		let wrapped =
			wrap_now(&chain, vec![bobs_permit.to_bytes().unwrap()]).unwrap();

		assert_eq!(passkey_ids(&wrapped), vec![ALICE.to_vec()]);
		assert!(wrapped.wrapped_permits.is_empty());
	}

	#[test]
	fn wrap_works_on_a_reloaded_chain() {
		let chain = alice_chain();
		let (keys, permit) = session(&chain);
		let reloaded = TrustedPasskeyChain::reload(
			chain.steps().unwrap(),
			ALICE.to_vec(),
			chain.head_hash().unwrap(),
		)
		.unwrap();

		let wrapped =
			wrap_now(&reloaded, vec![permit.to_bytes().unwrap()]).unwrap();

		assert_eq!(unwrap_as_passkey(&chain, &wrapped, ALICE), CONTENT_KEY);
		assert_eq!(unwrap_as_session(&wrapped, &keys, &permit), CONTENT_KEY);
	}

	#[test]
	fn wrap_refuses_a_chain_with_rejected_steps() {
		let chain = alice_chain();
		let adding_bob = chain
			.create_next_step_adding_passkey(
				BOB.to_vec(),
				PRF_INPUT.to_vec(),
				BOB_PRF_OUTPUT.to_vec(),
			)
			.unwrap();
		// Also builds on step 1, so it can't follow the step adding Bob.
		let adding_carol = chain
			.create_next_step_adding_passkey(
				b"carol-credential".to_vec(),
				PRF_INPUT.to_vec(),
				vec![4; 32],
			)
			.unwrap();
		let mut steps = chain.steps().unwrap();
		steps.push(adding_bob);
		steps.push(adding_carol);
		let loaded = TrustedPasskeyChain::load(
			steps,
			ALICE.to_vec(),
			ALICE_PRF_OUTPUT.to_vec(),
			None,
		)
		.unwrap();
		assert_eq!(loaded.rejected_steps().unwrap(), 1);

		assert_eq!(error_code(wrap_now(&loaded, vec![])), "steps_rejected");
	}

	#[test]
	fn wrap_refuses_a_content_key_that_is_not_32_bytes() {
		let chain = alice_chain();

		for length in [0, 16, 24, 31, 33, 40] {
			let result =
				wrap_key_for_account_recipients(&chain, vec![], vec![5; length]);
			assert_eq!(error_code(result), "invalid_input", "{length} bytes");
		}
	}

	#[test]
	fn wrap_uses_a_fresh_throwaway_key_each_call() {
		let chain = alice_chain();

		let first = wrap_now(&chain, vec![]).unwrap();
		let second = wrap_now(&chain, vec![]).unwrap();

		assert_ne!(first.ephemeral_public_key, second.ephemeral_public_key);
	}

	#[test]
	fn a_session_restores_after_another_tab_added_a_passkey() {
		// What the example page and wallet-frontend do on reload: rebuild the
		// chain from the remembered step and check the permit against the head.
		let chain = alice_chain();
		let (keys, permit) = session(&chain);
		let remembered = chain.head_hash().unwrap();
		add_bob(&chain);

		let reloaded = TrustedPasskeyChain::reload(
			chain.steps().unwrap(),
			ALICE.to_vec(),
			remembered.clone(),
		)
		.unwrap();
		let keys = SessionKeys::from_bytes(keys.to_bytes().unwrap()).unwrap();
		let permit = SessionPermit::from_bytes(permit.to_bytes().unwrap()).unwrap();

		assert_ne!(reloaded.head_hash().unwrap(), remembered);
		let data = permit
			.verify_self(&reloaded, reloaded.head_hash().unwrap())
			.unwrap();
		assert_eq!(data.credential_id(), ALICE.to_vec());
		assert!(permit.matches(&keys).unwrap());
	}

	#[test]
	fn a_restored_session_signs_under_the_new_head_after_a_passkey_was_added() {
		let chain = alice_chain();
		let (keys, permit) = session(&chain);
		let remembered = chain.head_hash().unwrap();
		add_bob(&chain);
		let reloaded = TrustedPasskeyChain::reload(
			chain.steps().unwrap(),
			ALICE.to_vec(),
			remembered,
		)
		.unwrap();

		let signed = keys
			.sign_data(&reloaded, &permit, b"wallet".to_vec())
			.unwrap();

		assert_eq!(signed.step_hash, reloaded.head_hash().unwrap());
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
	fn a_permit_still_checks_out_against_the_step_it_was_made_under() {
		// Readers check an object against the step it names, which can be older
		// than the head.
		let chain = alice_chain();
		let (_, permit) = session(&chain);
		let issued_under = chain.head_hash().unwrap();
		add_bob(&chain);

		assert!(permit.verify_self(&chain, issued_under).is_ok());
		assert!(
			permit
				.verify_self(&chain, chain.head_hash().unwrap())
				.is_ok()
		);
	}

	#[test]
	fn a_session_doesnt_restore_after_another_tab_removed_its_passkey() {
		let chain = alice_and_bob_chain();
		let bob = load_as_bob(&chain);
		session(&bob);
		let remembered = bob.head_hash().unwrap();
		let step = chain
			.create_next_step_removing_passkey(BOB.to_vec())
			.unwrap();
		chain.append(step).unwrap();

		let reloaded = TrustedPasskeyChain::reload(
			chain.steps().unwrap(),
			BOB.to_vec(),
			remembered,
		);

		assert_eq!(error_code(reloaded), "passkey_not_trusted");
	}

	#[test]
	fn a_removed_passkeys_permit_fails_against_the_new_head() {
		// The second line of defence: even with a chain that loaded, a permit
		// from a passkey that's no longer in the head doesn't check out there.
		let chain = alice_and_bob_chain();
		let bob = load_as_bob(&chain);
		let (_, bobs_permit) = session(&bob);
		let step = chain
			.create_next_step_removing_passkey(BOB.to_vec())
			.unwrap();
		chain.append(step).unwrap();

		let result = bobs_permit.verify_self(&chain, chain.head_hash().unwrap());

		assert_eq!(error_code(result), "invalid_permit");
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

	fn wrap_now(
		chain: &TrustedPasskeyChain,
		permits: Vec<Vec<u8>>,
	) -> Result<WrappedKeys, UniffiError> {
		wrap_key_for_account_recipients(chain, permits, CONTENT_KEY.to_vec())
	}

	fn load_as_bob(chain: &TrustedPasskeyChain) -> TrustedPasskeyChain {
		TrustedPasskeyChain::load(
			chain.steps().unwrap(),
			BOB.to_vec(),
			BOB_PRF_OUTPUT.to_vec(),
			None,
		)
		.unwrap()
	}

	/// What another tab does: Alice adds Bob, and the step lands on the backend.
	fn add_bob(chain: &TrustedPasskeyChain) {
		let step = chain
			.create_next_step_adding_passkey(
				BOB.to_vec(),
				PRF_INPUT.to_vec(),
				BOB_PRF_OUTPUT.to_vec(),
			)
			.unwrap();
		chain.append(step).unwrap();
	}

	fn passkey_ids(wrapped: &WrappedKeys) -> Vec<Vec<u8>> {
		let mut ids: Vec<_> = wrapped
			.wrapped_passkeys
			.iter()
			.map(|p| p.credential_id.clone())
			.collect();
		ids.sort();
		ids
	}

	fn permit_hashes(wrapped: &WrappedKeys) -> Vec<Vec<u8>> {
		wrapped
			.wrapped_permits
			.iter()
			.map(|p| p.permit_hash.clone())
			.collect()
	}

	fn passkey_entry(wrapped: &WrappedKeys, credential_id: &[u8]) -> Vec<u8> {
		wrapped
			.wrapped_passkeys
			.iter()
			.find(|p| p.credential_id == credential_id)
			.expect("no entry for this passkey")
			.wrapped_key
			.clone()
	}

	fn permit_entry(wrapped: &WrappedKeys, hash: &[u8]) -> Vec<u8> {
		wrapped
			.wrapped_permits
			.iter()
			.find(|p| p.permit_hash == hash)
			.expect("no entry for this permit")
			.wrapped_key
			.clone()
	}

	fn unwrap_as_passkey(
		chain: &TrustedPasskeyChain,
		wrapped: &WrappedKeys,
		credential_id: &[u8],
	) -> Vec<u8> {
		chain
			.unwrap_key(
				wrapped.ephemeral_public_key.clone(),
				passkey_entry(wrapped, credential_id),
			)
			.unwrap()
	}

	fn unwrap_as_session(
		wrapped: &WrappedKeys,
		keys: &SessionKeys,
		permit: &SessionPermit,
	) -> Vec<u8> {
		keys
			.unwrap_key(
				wrapped.ephemeral_public_key.clone(),
				permit_entry(wrapped, &permit.hash().unwrap()),
			)
			.unwrap()
	}

	/// A well-formed step hash that names no step in any test chain.
	fn elsewhere() -> Vec<u8> {
		Hash::sha512(b"elsewhere").to_bytes().unwrap()
	}

	/// Step hashes the wrappers must refuse before looking at the chain.
	fn invalid_hashes() -> Vec<(&'static str, Vec<u8>)> {
		vec![
			("empty", vec![]),
			("bare digest", vec![0; 64]),
			("unsupported alg", cbor_hash(&[0x2f], &[0; 32])),
			("wrong length", cbor_hash(&[0x38, 0x2b], &[0; 48])),
		]
	}

	/// CBOR `[alg, bstr]`, with `alg` already encoded.
	fn cbor_hash(alg: &[u8], digest: &[u8]) -> Vec<u8> {
		[&[0x82][..], alg, &[0x58, digest.len() as u8][..], digest].concat()
	}
}
