use siros_wallet_private_data::session_keys::{
	Error,
	keys::Keys,
	permit::{Permit, PermitData},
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

	/// Deserialize and validates session keys. Errors if invalid.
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
	/// Creates a permit for `keys`, signed by this device's passkey. `chain`
	/// must come from `create` or `load` (a passkey login), not `reload`.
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

	/// Checks the permit against the chain step an object names: that step must
	/// list the passkey, and the passkey must have signed the permit. Doesn't
	/// check expiry, so old objects keep working.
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

	/// The permit's ID: SHA-256 of its data. Object headers tag each session's
	/// wrapped CEK with it. The signature is left out, since an ECDSA signature
	/// can be changed without the key and would change the ID.
	pub fn hash(&self) -> Vec<u8> {
		self.inner.hash().to_vec()
	}

	/// Whether this permit is for `keys`.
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

/// What a session permit says. Only trust it once `verify_self` returned it.
/// Never changed after it's made, so it needs no lock to be shared.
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

#[cfg(test)]
mod tests {
	use std::time::{SystemTime, UNIX_EPOCH};

	use super::*;

	const ALICE: &[u8] = b"alice-credential";
	const PRF_INPUT: &[u8] = &[1; 32];
	const ALICE_PRF_OUTPUT: &[u8] = &[2; 32];
	const DAY: u64 = 24 * 60 * 60;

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

	fn alice_chain() -> TrustedPasskeyChain {
		TrustedPasskeyChain::create(
			ALICE.to_vec(),
			PRF_INPUT.to_vec(),
			ALICE_PRF_OUTPUT.to_vec(),
		)
		.unwrap()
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
}
