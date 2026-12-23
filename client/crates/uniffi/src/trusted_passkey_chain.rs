use std::sync::{Mutex, MutexGuard};

use siros_wallet_private_data::cose::keys::Key;
use siros_wallet_private_data::hash::Hash;
use siros_wallet_private_data::trusted_passkey_chain::{
	self, Chain, ChainSigner, Error, PackedStep, Passkey, PasskeyRecord,
	PasskeyRecords, Unlocked, create_chain, create_next_step_adding_passkey,
	create_next_step_removing_passkey, load_chain, reload_chain, unlock_passkey,
};

use siros_wallet_private_data_crypto::RustCrypto;

use crate::errors::UniffiError;

#[derive(uniffi::Object)]
pub struct TrustedPasskeyChain {
	inner: Mutex<Chain>,
	unlocked: Option<Unlocked>,
	crypto: RustCrypto,
}

#[uniffi::export]
impl TrustedPasskeyChain {
	/// Creates a new trusted passkey chain with the given passkey
	#[uniffi::constructor]
	pub fn create(
		credential_id: Vec<u8>,
		prf_input: Vec<u8>,
		prf_output: Vec<u8>,
	) -> Result<Self, UniffiError> {
		let crypto = RustCrypto;

		pollster::block_on(async {
			let (passkey, unlocked) =
				Passkey::new(&crypto, credential_id, prf_input, &prf_output).await?;

			let (chain, _, _) =
				create_chain(&crypto, passkey, unlocked.signer().clone()).await?;

			let created = Self {
				inner: Mutex::new(chain),
				crypto,
				unlocked: Some(unlocked),
			};

			Ok(created)
		})
	}

	/// Loads a passkey trust chain from its steps and the passkey records they
	/// list, unlocking it with the passkey's PRF output.
	#[uniffi::constructor]
	pub fn load(
		steps: Vec<Vec<u8>>,
		passkey_records: Vec<Vec<u8>>,
		credential_id: Vec<u8>,
		prf_output: Vec<u8>,
		remembered: Option<Vec<u8>>,
	) -> Result<Self, UniffiError> {
		let crypto = RustCrypto;

		pollster::block_on(async {
			let packed_steps = steps
				.iter()
				.map(|b| PackedStep::from_bytes(b))
				.collect::<Result<Vec<_>, _>>()?;
			let passkey_records = parse_passkey_records(&passkey_records);

			let remembered = remembered
				.map(|bytes| Hash::from_bytes(&bytes))
				.transpose()
				.map_err(|_| Error::InvalidInput("invalid remembered hash"))?;

			let (current_passkey, unlocked) = unlock_passkey(
				&crypto,
				&packed_steps,
				&passkey_records,
				&credential_id,
				&prf_output,
			)
			.await?;

			let chain = load_chain(
				&crypto,
				packed_steps,
				passkey_records,
				&credential_id,
				current_passkey.chain_signing_key(),
				remembered,
			)
			.await?;

			let created = Self {
				inner: Mutex::new(chain),
				unlocked: Some(unlocked),
				crypto,
			};

			Ok(created)
		})
	}

	/// Reloads a chain without a passkey unlock, from the step remembered
	/// at the last login. The result can't sign or change the chain.
	#[uniffi::constructor]
	pub fn reload(
		steps: Vec<Vec<u8>>,
		passkey_records: Vec<Vec<u8>>,
		credential_id: Vec<u8>,
		remembered: Vec<u8>,
	) -> Result<Self, UniffiError> {
		let crypto = RustCrypto;
		let packed_steps = steps
			.iter()
			.map(|b| PackedStep::from_bytes(b))
			.collect::<Result<Vec<_>, _>>()?;
		let passkey_records = parse_passkey_records(&passkey_records);
		let remembered = Hash::from_bytes(&remembered)
			.map_err(|_| Error::InvalidInput("invalid remembered hash"))?;
		pollster::block_on(async {
			let chain = reload_chain(
				&crypto,
				packed_steps,
				passkey_records,
				&credential_id,
				remembered,
			)
			.await?;

			Ok(Self {
				inner: Mutex::new(chain),
				unlocked: None,
				crypto,
			})
		})
	}

	/// Returns the number of rejected chain steps (if any)
	pub fn rejected_steps(&self) -> Result<u64, UniffiError> {
		let chain = self.chain()?;
		Ok(chain.rejected_steps() as u64)
	}
	/// Returns the reason for chain rejection (if any)
	pub fn rejected_reason(&self) -> Result<Option<String>, UniffiError> {
		let chain = self.chain()?;
		Ok(chain.rejected_reason())
	}

	/// Appends a new step to the chain, with the passkey records it adds
	pub fn append(
		&self,
		step: Vec<u8>,
		new_passkey_records: Vec<Vec<u8>>,
	) -> Result<(), UniffiError> {
		let packed_step = PackedStep::from_bytes(&step)?;
		let new_passkey_records = parse_passkey_records(&new_passkey_records);
		pollster::block_on(self.chain()?.append(
			&self.crypto,
			packed_step,
			new_passkey_records,
		))?;

		Ok(())
	}

	/// Returns the trusted passkeys in the last step
	pub fn trusted_passkeys(&self) -> Result<Vec<TrustedPasskey>, UniffiError> {
		let trusted_passkeys = self
			.chain()?
			.trusted_passkeys()?
			.map(|p| TrustedPasskey {
				credential_id: p.credential_id().to_vec(),
				prf_input: p.prf_input().to_vec(),
				recipient_key: p.recipient_key().public().bytes().to_vec(),
			})
			.collect();

		Ok(trusted_passkeys)
	}

	/// Returns the hash of the last step
	pub fn head_hash(&self) -> Result<Vec<u8>, UniffiError> {
		Ok(self.chain()?.head_hash()?.to_bytes().map_err(Error::from)?)
	}

	/// Returns all steps in the chain
	pub fn steps(&self) -> Result<Vec<Vec<u8>>, UniffiError> {
		let steps = self
			.chain()?
			.packed_steps()
			.iter()
			.map(|s| s.to_bytes())
			.collect::<Result<Vec<_>, _>>()?;

		Ok(steps)
	}

	/// Returns the passkey records the steps list, to store next to the
	/// steps. After `create`, upload them with the first step.
	pub fn passkey_records(&self) -> Result<Vec<Vec<u8>>, UniffiError> {
		Ok(
			self
				.chain()?
				.passkey_records()
				.iter()
				.map(|r| r.to_bytes())
				.collect(),
		)
	}

	/// Creates the next step with a new passkey, and the new passkey's
	/// record. Does not append them to the chain: upload both, then pass them
	/// to `append`.
	pub fn create_next_step_adding_passkey(
		&self,
		credential_id: Vec<u8>,
		prf_input: Vec<u8>,
		prf_output: Vec<u8>,
	) -> Result<NewStep, UniffiError> {
		// The chain lock is taken before the async block and held by the
		// caller's binding, never across an await point inside it.
		let chain_guard = self.chain()?;
		let existing_signer = self.chain_signer()?.clone();
		pollster::block_on(async {
			let (passkey, unlocked) =
				Passkey::new(&self.crypto, credential_id, prf_input, &prf_output)
					.await?;

			let (step, passkey_record) = create_next_step_adding_passkey(
				&self.crypto,
				&chain_guard,
				passkey,
				existing_signer,
				unlocked.signer().clone(),
			)
			.await?;

			Ok(NewStep {
				step: step.to_bytes()?,
				passkey_record: passkey_record.to_bytes(),
			})
		})
	}

	/// Creates the next step removing a passkey.
	/// Does not append the step to the chain.
	pub fn create_next_step_removing_passkey(
		&self,
		credential_id: Vec<u8>,
	) -> Result<Vec<u8>, UniffiError> {
		let step = pollster::block_on(create_next_step_removing_passkey(
			&self.crypto,
			&*self.chain()?,
			&credential_id,
			self.chain_signer()?.clone(),
		))?;

		Ok(step.to_bytes()?)
	}

	/// Opens data after a passkey login. A reloaded chain has no passkey key,
	/// so use the session keys there.
	pub fn decrypt(
		&self,
		bytes: Vec<u8>,
		external_aad: Vec<u8>,
	) -> Result<Vec<u8>, UniffiError> {
		let Some(unlocked) = &self.unlocked else {
			return Err(
				Error::UnlockFailed(
					"a reloaded chain can't decrypt: use the session keys",
				)
				.into(),
			);
		};

		pollster::block_on(async {
			let decrypted = unlocked
				.decrypt(&self.crypto, &bytes, &external_aad)
				.await?;

			Ok(decrypted)
		})
	}
}

// Kept out of the exported impl, so UniFFI doesn't try to expose it.
impl TrustedPasskeyChain {
	pub(crate) fn chain(&self) -> Result<MutexGuard<'_, Chain>, Error> {
		self
			.inner
			.lock()
			.map_err(|_| Error::Internal("chain lock poisoned".into()))
	}

	/// The chain signer. Only set after a passkey unlock, never on a restored
	/// chain.
	pub(crate) fn chain_signer(&self) -> Result<&ChainSigner, Error> {
		let Some(unlocked) = &self.unlocked else {
			return Err(Error::UnlockFailed(
				"changing the chain needs a passkey unlock",
			));
		};

		Ok(unlocked.signer())
	}
}

#[derive(uniffi::Record)]
pub struct TrustedPasskey {
	pub credential_id: Vec<u8>,
	pub prf_input: Vec<u8>,
	pub recipient_key: Vec<u8>,
}

/// Read before any check, to know what to prompt the passkey with.
/// A wrong PRF input from a bad backend only makes the unlock fail.
#[uniffi::export]
pub fn unverified_passkeys(
	steps: Vec<Vec<u8>>,
	passkey_records: Vec<Vec<u8>>,
) -> Result<Vec<UnverifiedPasskey>, UniffiError> {
	let packed_steps: Vec<PackedStep> = steps
		.iter()
		.filter_map(|b| PackedStep::from_bytes(b).ok())
		.collect();
	let passkey_records = parse_passkey_records(&passkey_records);

	let unverified_passkeys =
		trusted_passkey_chain::unverified_passkeys(&packed_steps, &passkey_records)
			.into_iter()
			.map(|p| UnverifiedPasskey {
				credential_id: p.credential_id,
				prf_input: p.prf_input,
			})
			.collect();

	Ok(unverified_passkeys)
}

#[derive(uniffi::Record)]
pub struct UnverifiedPasskey {
	pub credential_id: Vec<u8>,
	pub prf_input: Vec<u8>,
}

/// A step adding a passkey, and that passkey's record.
#[derive(uniffi::Record)]
pub struct NewStep {
	pub step: Vec<u8>,
	pub passkey_record: Vec<u8>,
}

/// Records come from the backend, so ones that can't be read are skipped:
/// only a record whose bytes match a hash a signed step lists is ever used.
fn parse_passkey_records(records: &[Vec<u8>]) -> PasskeyRecords {
	records
		.iter()
		.filter_map(|b| PasskeyRecord::from_bytes(b).ok())
		.collect::<Vec<_>>()
		.into()
}

#[cfg(test)]
mod tests {
	use coset::{CoseEncrypt, TaggedCborSerializable};

	use super::*;
	use crate::session_keys::encrypt_for_account_recipients;

	const ALICE: &[u8] = b"alice-credential";
	const BOB: &[u8] = b"bob-credential";
	const PRF_INPUT: &[u8] = &[1; 32];
	const ALICE_PRF_OUTPUT: &[u8] = &[2; 32];
	const BOB_PRF_OUTPUT: &[u8] = &[3; 32];
	const PLAINTEXT: &[u8] = b"the wallet";
	const AAD: &[u8] = b"object header";

	#[test]
	fn create_trusts_only_the_new_passkey() {
		assert_eq!(trusted_ids(&alice_chain()), vec![ALICE.to_vec()]);
	}

	#[test]
	fn trusted_passkeys_include_the_prf_input_to_prompt_with() {
		let chain = alice_chain();

		let passkeys = chain.trusted_passkeys().unwrap();

		assert_eq!(passkeys.len(), 1);
		assert_eq!(passkeys[0].prf_input, PRF_INPUT.to_vec());
	}

	#[test]
	fn each_trusted_passkey_has_its_own_prf_input() {
		let chain = alice_chain();
		let bobs_prf_input = vec![9; 32];
		let new = chain
			.create_next_step_adding_passkey(
				BOB.to_vec(),
				bobs_prf_input.clone(),
				BOB_PRF_OUTPUT.to_vec(),
			)
			.unwrap();
		chain.append(new.step, vec![new.passkey_record]).unwrap();

		let passkeys = chain.trusted_passkeys().unwrap();
		let prf_input_of = |id: &[u8]| {
			passkeys
				.iter()
				.find(|p| p.credential_id == id)
				.map(|p| p.prf_input.clone())
				.expect("passkey not trusted")
		};

		assert_eq!(prf_input_of(ALICE), PRF_INPUT.to_vec());
		assert_eq!(prf_input_of(BOB), bobs_prf_input);
	}

	#[test]
	fn unverified_passkeys_is_empty_without_steps() {
		assert!(unverified(vec![], vec![]).is_empty());
	}

	#[test]
	fn unverified_passkeys_lists_a_new_chains_passkey_with_its_prf_input() {
		let chain = alice_chain();

		let found = unverified(chain.steps().unwrap(), records(&chain));

		assert_eq!(pairs(&found), vec![(ALICE.to_vec(), PRF_INPUT.to_vec())]);
	}

	#[test]
	fn unverified_passkeys_gives_each_passkey_its_own_prf_input() {
		// What a new device does: it has only the backend's steps and
		// records, and needs every PRF input before the passkey prompt.
		let chain = alice_chain();
		let bobs_prf_input = vec![9; 32];
		let new = chain
			.create_next_step_adding_passkey(
				BOB.to_vec(),
				bobs_prf_input.clone(),
				BOB_PRF_OUTPUT.to_vec(),
			)
			.unwrap();
		chain.append(new.step, vec![new.passkey_record]).unwrap();

		let found = unverified(chain.steps().unwrap(), records(&chain));

		assert_eq!(
			pairs(&found),
			vec![
				(ALICE.to_vec(), PRF_INPUT.to_vec()),
				(BOB.to_vec(), bobs_prf_input)
			]
		);
	}

	#[test]
	fn unverified_passkeys_still_lists_a_removed_passkey() {
		// So its login reaches `load`, which says passkey_not_trusted.
		let chain = alice_and_bob_chain();
		let step = chain
			.create_next_step_removing_passkey(BOB.to_vec())
			.unwrap();
		chain.append(step, vec![]).unwrap();

		let found = unverified(chain.steps().unwrap(), records(&chain));

		assert!(found.iter().any(|p| p.credential_id == BOB));
	}

	#[test]
	fn unverified_passkeys_skips_bytes_that_are_not_a_step() {
		let chain = alice_chain();
		let mut steps = chain.steps().unwrap();
		steps.push(b"not a step".to_vec());
		steps.push(vec![]);

		let found = unverified(steps, records(&chain));

		assert_eq!(pairs(&found), vec![(ALICE.to_vec(), PRF_INPUT.to_vec())]);
	}

	#[test]
	fn unverified_passkeys_skips_bytes_that_are_not_a_record() {
		let chain = alice_chain();
		let mut records = records(&chain);
		records.push(b"not a record".to_vec());

		let found = unverified(chain.steps().unwrap(), records);

		assert_eq!(pairs(&found), vec![(ALICE.to_vec(), PRF_INPUT.to_vec())]);
	}

	#[test]
	fn unverified_passkeys_is_empty_when_nothing_can_be_read() {
		assert!(
			unverified(vec![b"not a step".to_vec(), vec![]], vec![]).is_empty()
		);
	}

	#[test]
	fn unverified_passkeys_lists_each_passkey_once() {
		let chain = alice_and_bob_chain();

		let found = unverified(chain.steps().unwrap(), records(&chain));

		assert_eq!(found.len(), 2);
	}

	#[test]
	fn a_created_chain_loads_again() {
		let chain = alice_chain();
		let loaded = TrustedPasskeyChain::load(
			chain.steps().unwrap(),
			records(&chain),
			ALICE.to_vec(),
			ALICE_PRF_OUTPUT.to_vec(),
			Some(chain.head_hash().unwrap()),
		)
		.unwrap();

		assert_eq!(trusted_ids(&loaded), vec![ALICE.to_vec()]);
		assert_eq!(loaded.head_hash().unwrap(), chain.head_hash().unwrap());
	}

	#[test]
	fn load_fails_without_the_passkey_records() {
		let chain = alice_chain();
		let result = TrustedPasskeyChain::load(
			chain.steps().unwrap(),
			vec![],
			ALICE.to_vec(),
			ALICE_PRF_OUTPUT.to_vec(),
			None,
		);

		assert_eq!(error_code(result), "unlock_failed");
	}

	#[test]
	fn a_loaded_chain_reloads_without_the_prf_output() {
		let chain = alice_and_bob_chain();
		let reloaded = TrustedPasskeyChain::reload(
			chain.steps().unwrap(),
			records(&chain),
			ALICE.to_vec(),
			chain.head_hash().unwrap(),
		)
		.unwrap();

		assert_eq!(trusted_ids(&reloaded), vec![ALICE.to_vec(), BOB.to_vec()]);
		assert_eq!(reloaded.head_hash().unwrap(), chain.head_hash().unwrap());
	}

	#[test]
	fn a_reloaded_chain_cannot_change_the_chain() {
		let chain = alice_and_bob_chain();
		let reloaded = TrustedPasskeyChain::reload(
			chain.steps().unwrap(),
			records(&chain),
			ALICE.to_vec(),
			chain.head_hash().unwrap(),
		)
		.unwrap();

		assert_eq!(
			error_code(reloaded.create_next_step_removing_passkey(BOB.to_vec())),
			"unlock_failed"
		);
	}

	#[test]
	fn load_fails_with_the_wrong_prf_output() {
		let chain = alice_chain();
		let result = TrustedPasskeyChain::load(
			chain.steps().unwrap(),
			records(&chain),
			ALICE.to_vec(),
			BOB_PRF_OUTPUT.to_vec(),
			None,
		);

		assert!(result.is_err());
	}

	#[test]
	fn load_rejects_a_rolled_back_chain() {
		let chain = alice_and_bob_chain();
		let steps = chain.steps().unwrap();
		let result = TrustedPasskeyChain::load(
			steps[..1].to_vec(),
			records(&chain),
			ALICE.to_vec(),
			ALICE_PRF_OUTPUT.to_vec(),
			Some(chain.head_hash().unwrap()),
		);

		assert!(result.is_err());
	}

	#[test]
	fn load_explains_an_invalid_remembered_hash() {
		let chain = alice_chain();
		let error = TrustedPasskeyChain::load(
			chain.steps().unwrap(),
			records(&chain),
			ALICE.to_vec(),
			ALICE_PRF_OUTPUT.to_vec(),
			Some(vec![0; 32]),
		)
		.err()
		.expect("load should fail");

		let UniffiError::Failed { code, message } = error;
		assert_eq!(code, "invalid_input");
		assert!(message.contains("invalid remembered hash"));
	}

	#[test]
	fn reload_refuses_an_invalid_remembered_hash() {
		let chain = alice_chain();

		let result = TrustedPasskeyChain::reload(
			chain.steps().unwrap(),
			records(&chain),
			ALICE.to_vec(),
			vec![0; 32],
		);

		assert!(matches!(
			result,
			Err(UniffiError::Failed { code, .. }) if code == "invalid_input"
		));
	}

	#[test]
	fn an_added_passkey_is_trusted_and_can_load() {
		let chain = alice_and_bob_chain();
		assert_eq!(trusted_ids(&chain), vec![ALICE.to_vec(), BOB.to_vec()]);

		let as_bob = TrustedPasskeyChain::load(
			chain.steps().unwrap(),
			records(&chain),
			BOB.to_vec(),
			BOB_PRF_OUTPUT.to_vec(),
			None,
		)
		.unwrap();
		assert_eq!(trusted_ids(&as_bob), vec![ALICE.to_vec(), BOB.to_vec()]);
	}

	#[test]
	fn a_removed_passkey_is_no_longer_trusted() {
		let chain = alice_and_bob_chain();
		let step = chain
			.create_next_step_removing_passkey(BOB.to_vec())
			.unwrap();
		chain.append(step, vec![]).unwrap();

		assert_eq!(trusted_ids(&chain), vec![ALICE.to_vec()]);
	}

	#[test]
	fn append_rejects_bytes_that_are_not_a_step() {
		let chain = alice_chain();

		assert!(chain.append(b"not a step".to_vec(), vec![]).is_err());
		assert_eq!(chain.steps().unwrap().len(), 1);
	}

	#[test]
	fn append_refuses_an_adding_step_without_its_record() {
		let chain = alice_chain();
		let new = chain
			.create_next_step_adding_passkey(
				BOB.to_vec(),
				PRF_INPUT.to_vec(),
				BOB_PRF_OUTPUT.to_vec(),
			)
			.unwrap();

		assert_eq!(error_code(chain.append(new.step, vec![])), "invalid_step");
		assert_eq!(chain.steps().unwrap().len(), 1);
	}

	#[test]
	fn a_new_chain_holds_its_passkeys_record() {
		let chain = alice_chain();

		assert_eq!(records(&chain).len(), 1);
	}

	#[test]
	fn an_added_passkeys_record_is_kept_with_the_chain() {
		let chain = alice_chain();
		let new = chain
			.create_next_step_adding_passkey(
				BOB.to_vec(),
				PRF_INPUT.to_vec(),
				BOB_PRF_OUTPUT.to_vec(),
			)
			.unwrap();
		chain
			.append(new.step, vec![new.passkey_record.clone()])
			.unwrap();

		let records = records(&chain);
		assert_eq!(records.len(), 2);
		assert!(records.contains(&new.passkey_record));
	}

	#[test]
	fn a_created_chain_decrypts_data_encrypted_for_its_passkey() {
		let chain = alice_chain();
		let bytes = encrypt_now(&chain);

		assert_eq!(chain.decrypt(bytes, AAD.to_vec()).unwrap(), PLAINTEXT);
	}

	#[test]
	fn a_loaded_chain_decrypts_data_encrypted_for_its_passkey() {
		let chain = alice_and_bob_chain();
		let bytes = encrypt_now(&chain);
		let as_bob = TrustedPasskeyChain::load(
			chain.steps().unwrap(),
			records(&chain),
			BOB.to_vec(),
			BOB_PRF_OUTPUT.to_vec(),
			None,
		)
		.unwrap();

		assert_eq!(as_bob.decrypt(bytes, AAD.to_vec()).unwrap(), PLAINTEXT);
	}

	#[test]
	fn decrypt_refuses_data_with_no_entry_for_its_passkey() {
		let chain = alice_chain();
		let bytes = encrypt_now(&chain);
		let new = chain
			.create_next_step_adding_passkey(
				BOB.to_vec(),
				PRF_INPUT.to_vec(),
				BOB_PRF_OUTPUT.to_vec(),
			)
			.unwrap();
		chain.append(new.step, vec![new.passkey_record]).unwrap();
		let as_bob = TrustedPasskeyChain::load(
			chain.steps().unwrap(),
			records(&chain),
			BOB.to_vec(),
			BOB_PRF_OUTPUT.to_vec(),
			None,
		)
		.unwrap();

		assert_eq!(
			error_code(as_bob.decrypt(bytes, AAD.to_vec())),
			"invalid_input"
		);
	}

	#[test]
	fn decrypt_refuses_a_changed_sealed_cek() {
		let chain = alice_chain();
		let bytes = with_changed_sealed_cek(&encrypt_now(&chain), ALICE);

		assert_eq!(
			error_code(chain.decrypt(bytes, AAD.to_vec())),
			"invalid_input"
		);
	}

	#[test]
	fn decrypt_refuses_another_external_aad() {
		let chain = alice_chain();
		let bytes = encrypt_now(&chain);

		assert_eq!(
			error_code(chain.decrypt(bytes, b"other header".to_vec())),
			"invalid_input"
		);
	}

	#[test]
	fn a_reloaded_chain_cannot_decrypt() {
		let chain = alice_chain();
		let bytes = encrypt_now(&chain);
		let reloaded = TrustedPasskeyChain::reload(
			chain.steps().unwrap(),
			records(&chain),
			ALICE.to_vec(),
			chain.head_hash().unwrap(),
		)
		.unwrap();

		assert_eq!(
			error_code(reloaded.decrypt(bytes, AAD.to_vec())),
			"unlock_failed"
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
		let new = chain
			.create_next_step_adding_passkey(
				BOB.to_vec(),
				PRF_INPUT.to_vec(),
				BOB_PRF_OUTPUT.to_vec(),
			)
			.unwrap();
		chain.append(new.step, vec![new.passkey_record]).unwrap();
		chain
	}

	fn records(chain: &TrustedPasskeyChain) -> Vec<Vec<u8>> {
		chain.passkey_records().unwrap()
	}

	fn trusted_ids(chain: &TrustedPasskeyChain) -> Vec<Vec<u8>> {
		let mut ids: Vec<_> = chain
			.trusted_passkeys()
			.unwrap()
			.into_iter()
			.map(|p| p.credential_id)
			.collect();
		ids.sort();
		ids
	}

	fn error_code<T>(result: Result<T, UniffiError>) -> String {
		match result {
			Ok(_) => panic!("expected an error"),
			Err(UniffiError::Failed { code, .. }) => code,
		}
	}

	/// What a writer does: encrypts for every passkey in the last step.
	fn encrypt_now(chain: &TrustedPasskeyChain) -> Vec<u8> {
		encrypt_for_account_recipients(
			chain,
			vec![],
			PLAINTEXT.to_vec(),
			AAD.to_vec(),
		)
		.unwrap()
	}

	fn with_changed_sealed_cek(bytes: &[u8], kid: &[u8]) -> Vec<u8> {
		let mut encrypt = CoseEncrypt::from_tagged_slice(bytes).unwrap();
		let recipient = encrypt
			.recipients
			.iter_mut()
			.find(|r| r.protected.header.key_id == kid)
			.expect("no recipient for this kid");
		recipient.ciphertext.as_mut().unwrap()[0] ^= 1;
		encrypt.to_tagged_vec().unwrap()
	}

	// The only call to `unverified_passkeys`, so dropping its `Result` changes
	// one line.
	fn unverified(
		steps: Vec<Vec<u8>>,
		passkey_records: Vec<Vec<u8>>,
	) -> Vec<UnverifiedPasskey> {
		unverified_passkeys(steps, passkey_records).unwrap()
	}

	/// (credential ID, PRF input) pairs, sorted, so the order doesn't matter.
	fn pairs(found: &[UnverifiedPasskey]) -> Vec<(Vec<u8>, Vec<u8>)> {
		let mut pairs: Vec<_> = found
			.iter()
			.map(|p| (p.credential_id.clone(), p.prf_input.clone()))
			.collect();
		pairs.sort();
		pairs
	}
}
