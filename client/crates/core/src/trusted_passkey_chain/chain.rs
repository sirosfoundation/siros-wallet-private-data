use std::collections::HashSet;

use super::passkey::Passkey;
use super::step::{PackedStep, ParsedStep, StepBody, build_step};
use crate::cose::keys::SigningKey;
use crate::cose::resources::CoseError;
use crate::cose::signing::verify_sign_signature;
use crate::deps::crypto::Crypto;
use crate::hash::Hash;
use crate::trusted_passkey_chain::ChainSigner;
use crate::trusted_passkey_chain::records::{PasskeyRecord, PasskeyRecords};
use crate::trusted_passkey_chain::resources::{Error, Result};
use crate::trusted_passkey_chain::unlocked::Unlocked;

#[derive(Default)]
pub struct Chain {
	pub(super) steps: Vec<ParsedStep>,
	pub(super) passkey_records: PasskeyRecords,
	pub(super) rejected: usize,
	pub(super) rejected_err: Option<Error>,
}

impl Chain {
	fn from_steps(
		steps: Vec<PackedStep>,
		passkey_records: PasskeyRecords,
	) -> Result<Self> {
		let parsed = steps
			.into_iter()
			.map(|step| ParsedStep::parse(step, &passkey_records))
			.collect::<Result<Vec<ParsedStep>>>()?;

		// walk backwards to check links
		for i in (1..parsed.len()).rev() {
			check_link(&parsed[i - 1], &parsed[i])?;
		}

		Ok(Self {
			steps: parsed,
			passkey_records,
			..Default::default()
		})
	}

	/// Checks `step` against the last step and adds it. On error the chain is unchanged.
	pub async fn append<C: Crypto>(
		&mut self,
		crypto: &C,
		step: PackedStep,
		new_passkey_records: PasskeyRecords,
	) -> Result<()> {
		let Some(last_step) = self.steps.last() else {
			return Err(Error::Internal("no last step".into()));
		};

		self.check_writable()?;

		let mut records = self.passkey_records.clone();
		records.extend(new_passkey_records);

		let parsed = ParsedStep::parse(step, &records)?;

		check_new_step(crypto, last_step, &parsed).await?;

		self.steps.push(parsed);
		self.passkey_records = records;

		Ok(())
	}

	/// The passkeys in the last step of the chain
	pub fn trusted_passkeys(&self) -> Result<&[Passkey]> {
		let step = self
			.steps
			.last()
			.ok_or_else(|| Error::Internal("no steps".into()))?;
		Ok(&step.passkeys)
	}

	pub fn is_trusted_signer(&self, signer: &ChainSigner) -> bool {
		self
			.trusted_passkeys()
			.map_or(false, |p| p.iter().any(|pk| pk.credential_id == signer.id))
	}

	/// The hash of the last step
	pub fn head_hash(&self) -> Result<Hash> {
		let step = self
			.steps
			.last()
			.ok_or_else(|| Error::Internal("no steps".into()))?;

		Ok(step.hash)
	}

	/// The packed steps for storage
	pub fn packed_steps(&self) -> Vec<PackedStep> {
		self.steps.iter().map(|s| s.packed.clone()).collect()
	}

	/// The passkey records the steps list, for storage next to the steps
	pub fn passkey_records(&self) -> &PasskeyRecords {
		&self.passkey_records
	}

	/// Lookup a step by hash
	pub fn step_by_hash(&self, hash: &Hash) -> Option<&ParsedStep> {
		self.steps.iter().find(|s| s.is_named_by(hash))
	}

	/// Get a passkey from a step by hash
	pub fn passkey_in_step(
		&self,
		hash: &Hash,
		credential_id: &[u8],
	) -> Option<&Passkey> {
		let step = self.step_by_hash(hash)?;
		step
			.passkeys
			.iter()
			.find(|p| p.credential_id == credential_id)
	}

	pub fn check_writable(&self) -> Result<()> {
		if let Some(err) = &self.rejected_err {
			return Err(Error::StepsRejected {
				rejected: self.rejected,
				reason: Box::new(err.clone()),
			});
		}
		Ok(())
	}

	pub fn rejected_steps(&self) -> usize {
		self.rejected
	}

	pub fn rejected_reason(&self) -> Option<String> {
		if let Some(r) = &self.rejected_err {
			Some(r.to_string())
		} else {
			None
		}
	}
}

/// Create a new chain with the first passkey. Returns the passkey's record
/// too, to be uploaded with the step.
pub async fn create_chain<C: Crypto>(
	crypto: &C,
	passkey: Passkey,
	signer: ChainSigner,
) -> Result<(Chain, PackedStep, PasskeyRecord)> {
	let record = PasskeyRecord::new(passkey)?;

	let step_body = StepBody {
		prev: None,
		passkey_records: vec![record.hash().clone()],
	};

	let step = build_step(crypto, &step_body, &[signer]).await?;

	let passkey_records = PasskeyRecords::from(vec![record.clone()]);
	let parsed_step = ParsedStep::parse(step.clone(), &passkey_records)?;

	// A signer that isn't this passkey'schain key fails here.
	check_first_step_signed(crypto, &parsed_step)
		.await
		.map_err(|e| match e {
			Error::InvalidStep(_) => {
				Error::InvalidInput("signer isn't this passkey's chain key")
			}
			other => other,
		})?;

	let chain = Chain {
		steps: vec![parsed_step],
		passkey_records,
		..Default::default()
	};

	Ok((chain, step, record))
}

/// Finds my passkey in `steps` and unlocks it. Only a record made with my PRF
/// output unlocks, so a record forged under my credential ID is skipped.
pub async fn unlock_passkey<C: Crypto>(
	crypto: &C,
	steps: &[PackedStep],
	passkey_records: &PasskeyRecords,
	credential_id: &[u8],
	prf_output: &[u8],
) -> Result<(Passkey, Unlocked)> {
	for step in steps {
		let Ok(parsed) = ParsedStep::parse(step.clone(), passkey_records) else {
			continue;
		};
		let Some(passkey) = parsed
			.passkeys
			.into_iter()
			.find(|p| p.credential_id == credential_id)
		else {
			continue;
		};
		if let Ok(unlocked) = passkey.unlock(crypto, prf_output).await {
			return Ok((passkey, unlocked));
		}
	}

	return Err(Error::UnlockFailed("no passkey found"));
}

/// Walks `steps` from the step my passkey signed when joining, and stops at the
/// first step that fails the checks.
pub async fn load_chain<C: Crypto>(
	crypto: &C,
	steps: Vec<PackedStep>,
	passkey_records: PasskeyRecords,
	current_id: &[u8],
	current_key: &SigningKey,
	remembered: Option<Hash>,
) -> Result<Chain> {
	// 1. where did current passkey join?
	let join_step = find_join_step(
		crypto,
		&steps,
		&passkey_records,
		current_id,
		current_key,
	)
	.await?;
	// 2. start chain from that step
	let past_steps = steps[..join_step].to_vec();
	let current_step = steps[join_step].clone();
	let future_steps = steps[join_step + 1..].to_vec();

	let mut chain = Chain::from_steps(past_steps, passkey_records)?;

	append_join_step(crypto, &mut chain, &current_step).await?;

	// 3. call chain.append() for each later step.
	append_future_steps(crypto, &mut chain, future_steps).await;

	// 4. rollback check, if needed
	if let Some(remembered) = remembered {
		let step_with_remembered = chain
			.steps
			.iter()
			.find(|step| step.is_named_by(&remembered));

		if step_with_remembered.is_none() {
			return Err(Error::RollbackDetected);
		}
	}

	// 5. am I still trusted?
	check_passkey_still_trusted(&chain, current_id)?;

	Ok(chain)
}

/// Reloads a chain without a passkey unlock, trusting everything up to
/// the remembered step. Steps after it are checked as in load_chain.
pub async fn reload_chain<C: Crypto>(
	crypto: &C,
	steps: Vec<PackedStep>,
	passkey_records: PasskeyRecords,
	current_id: &[u8],
	remembered: Hash,
) -> Result<Chain> {
	// 1. find the remembered step
	let remembered_step =
		find_remembered_step(&steps, &passkey_records, &remembered)
			.ok_or(Error::RollbackDetected)?;
	let remembered_and_past_steps = steps[..remembered_step + 1].to_vec();
	let future_steps = steps[remembered_step + 1..].to_vec();

	// 2. use from_steps for everything up to and including it
	let mut chain =
		Chain::from_steps(remembered_and_past_steps, passkey_records)?;

	// 3. append the rest
	append_future_steps(crypto, &mut chain, future_steps).await;

	// 4. am i still trusted?
	check_passkey_still_trusted(&chain, current_id)?;

	Ok(chain)
}

/// Create a new step adding a passkey based on an existing chain. Returns
/// the new passkey's record too, to be uploaded and appended with the step.
pub async fn create_next_step_adding_passkey<C: Crypto>(
	crypto: &C,
	chain: &Chain,
	passkey: Passkey,
	existing_signer: ChainSigner,
	new_signer: ChainSigner,
) -> Result<(PackedStep, PasskeyRecord)> {
	chain.check_writable()?;

	let last_step = chain
		.steps
		.last()
		.ok_or(Error::Internal("chain has no steps".into()))?;

	let last_hash = last_step.hash;

	let record = PasskeyRecord::new(passkey)?;

	let mut hashes = last_step.body.passkey_records.clone();
	hashes.push(record.hash().clone());

	let step_body = StepBody {
		prev: Some(last_hash),
		passkey_records: hashes,
	};

	let step =
		build_step(crypto, &step_body, &[existing_signer, new_signer]).await?;

	// validate new step
	let mut records = chain.passkey_records.clone();
	records.push(record.clone());
	check_new_step(crypto, last_step, &ParsedStep::parse(step.clone(), &records)?)
		.await?;

	Ok((step, record))
}

/// Create a new step removing a passkey based on an existing chain
pub async fn create_next_step_removing_passkey<C: Crypto>(
	crypto: &C,
	chain: &Chain,
	id: &[u8],
	signer: ChainSigner,
) -> Result<PackedStep> {
	chain.check_writable()?;

	let last_step = chain
		.steps
		.last()
		.ok_or(Error::Internal("chain has no steps".into()))?;

	let last_hash = last_step.hash;

	// `passkeys` and `body.passkey_records` are in the same order.
	let hashes: Vec<Hash> = last_step
		.passkeys
		.iter()
		.zip(&last_step.body.passkey_records)
		.filter(|(passkey, _)| passkey.credential_id != id)
		.map(|(_, hash)| hash.clone())
		.collect();

	if hashes.len() == last_step.body.passkey_records.len() {
		return Err(Error::InvalidInput("passkey not found"));
	}
	if hashes.is_empty() {
		return Err(Error::InvalidInput("cant remove the last passkey"));
	}

	let step_body = StepBody {
		prev: Some(last_hash),
		passkey_records: hashes,
	};

	let step = build_step(crypto, &step_body, &[signer]).await?;

	check_new_step(
		crypto,
		last_step,
		&ParsedStep::parse(step.clone(), &chain.passkey_records)?,
	)
	.await?;

	Ok(step)
}

// Check new step is valid, error out if it's not
async fn check_new_step<C: Crypto>(
	crypto: &C,
	prev: &ParsedStep,
	next: &ParsedStep,
) -> Result<()> {
	check_passkey_list(next)?;
	check_link(prev, next)?;

	let new_passkey = new_passkey(prev, next)?;
	if let Some(new_passkey) = &new_passkey {
		check_new_passkey_signed(crypto, next, new_passkey).await?;
	}

	check_signed_by_last_step(crypto, prev, next, &new_passkey).await?;

	Ok(())
}

fn check_passkey_list(step: &ParsedStep) -> Result<()> {
	if step.passkeys.is_empty() {
		return Err(Error::InvalidStep("no passkeys in step body"));
	}

	let mut seen = HashSet::new();
	for p in &step.passkeys {
		if !seen.insert(&p.credential_id) {
			return Err(Error::InvalidStep("duplicate passkeys"));
		}
	}

	Ok(())
}

fn check_link(prev: &ParsedStep, next: &ParsedStep) -> Result<()> {
	// reject if prev is missing for non-first step
	if next.body.prev.is_none() {
		return Err(Error::InvalidStep("missing prev hash"));
	}

	// reject a mismatched prev hash, hashing with the algorithm `prev` names
	if !next.body.prev.is_some_and(|hash| prev.is_named_by(&hash)) {
		return Err(Error::InvalidStep("invalid prev hash"));
	}
	Ok(())
}

fn new_passkey(
	prev: &ParsedStep,
	next: &ParsedStep,
) -> Result<Option<Passkey>> {
	for passkey in &next.passkeys {
		let same_id = prev
			.passkeys
			.iter()
			.find(|p| p.credential_id == passkey.credential_id);
		if same_id.is_some_and(|p| p != passkey) {
			return Err(Error::InvalidStep("existing passkey changed"));
		}
	}

	let new_passkeys = next
		.passkeys
		.iter()
		.filter(|passkey| !prev.passkeys.contains(passkey))
		.collect::<Vec<&Passkey>>();

	// reject if morethan one new passkey
	if new_passkeys.clone().len() > 1 {
		return Err(Error::InvalidStep(
			"only one new passkey may be added at a time",
		));
	}

	let Some(new_passkey) = new_passkeys.get(0) else {
		return Ok(None);
	};
	Ok(Some((*new_passkey).clone()))
}

async fn check_new_passkey_signed<C: Crypto>(
	crypto: &C,
	next: &ParsedStep,
	new_passkey: &Passkey,
) -> Result<()> {
	// reject if the new passkey didn't sign
	let new_key_signing_key = &new_passkey.chain_signing_key;
	let new_key_signature = next
		.sign
		.signatures
		.iter()
		.find(|s| s.protected.header.key_id == new_passkey.credential_id);

	match new_key_signature {
		Some(signature) => {
			verify_sign_signature(crypto, &next.sign, signature, new_key_signing_key)
				.await
				.map_err(|e| match e {
					CoseError::BadSignature => {
						Error::InvalidStep("new passkey did not sign")
					}
					other => other.into(),
				})?;
		}
		None => return Err(Error::InvalidStep("new key not signed")),
	}

	Ok(())
}

async fn check_signed_by_last_step<C: Crypto>(
	crypto: &C,
	prev: &ParsedStep,
	next: &ParsedStep,
	new_passkey: &Option<Passkey>,
) -> Result<()> {
	// reject if only signed by unknown passkeys
	let known_passkeys = prev.passkeys.clone();
	let mut signed_by_last_step = 0;
	for signature in &next.sign.signatures {
		if let Some(new_passkey) = new_passkey {
			if new_passkey.credential_id == signature.protected.header.key_id {
				continue;
			}
		}

		let Some(passkey) = known_passkeys
			.iter()
			.find(|p| p.credential_id == signature.protected.header.key_id)
		else {
			return Err(Error::InvalidStep("unknown signer"));
		};

		let signing_key = &passkey.chain_signing_key;

		verify_sign_signature(crypto, &next.sign, signature, signing_key)
			.await
			.map_err(|e| match e {
				CoseError::BadSignature => Error::InvalidStep("signed by wrong key"),
				other => other.into(),
			})?;

		signed_by_last_step += 1;
	}

	if signed_by_last_step == 0 {
		return Err(Error::InvalidStep("no valid signatures"));
	}

	Ok(())
}

async fn find_join_step<C: Crypto>(
	crypto: &C,
	steps: &[PackedStep],
	passkey_records: &PasskeyRecords,
	id: &[u8],
	current_key: &SigningKey,
) -> Result<usize> {
	// a step from a newer version can't be read, so it could be the one
	let mut newer_version = None;

	for (index, step) in steps.iter().enumerate() {
		let parsed = match ParsedStep::parse(step.clone(), passkey_records) {
			Ok(parsed) => parsed,
			Err(Error::UnsupportedVersion(version)) => {
				newer_version.get_or_insert(version);
				continue;
			}
			Err(_) => continue,
		};

		let step_passkey = parsed.passkeys.iter().find(|p| p.credential_id == id);

		match step_passkey {
			Some(_) => {
				let signature = parsed
					.sign
					.signatures
					.iter()
					.find(|s| s.protected.header.key_id == id);

				match signature {
					Some(sig) => {
						verify_sign_signature(crypto, &parsed.sign, sig, current_key)
							.await
							.map_err(|e| match e {
								CoseError::BadSignature => {
									Error::InvalidStep("invalid signature")
								}
								other => other.into(),
							})?;

						return Ok(index);
					}
					None => continue,
				}
			}
			None => continue,
		}
	}

	if let Some(version) = newer_version {
		return Err(Error::UnsupportedVersion(version));
	}

	Err(Error::InvalidStep("join step not found"))
}

async fn append_join_step<C: Crypto>(
	crypto: &C,
	chain: &mut Chain,
	step: &PackedStep,
) -> Result<()> {
	// has past steps
	if !chain.steps.is_empty() {
		chain
			.append(crypto, step.clone(), PasskeyRecords::default())
			.await?;

		return Ok(());
	}

	let parsed = ParsedStep::parse(step.to_owned(), &chain.passkey_records)?;

	// is first step in chain.
	if !parsed.body.prev.is_none() {
		return Err(Error::InvalidStep("chain is empty but step has prev"));
	}

	check_passkey_list(&parsed)?;
	check_first_step_signed(crypto, &parsed).await?;

	chain.steps.push(parsed);

	Ok(())
}

/// Every passkey is new in a first step, so each must prove it holds its
/// chain signing key, as a new passkey in a later step does.
async fn check_first_step_signed<C: Crypto>(
	crypto: &C,
	step: &ParsedStep,
) -> Result<()> {
	for signature in &step.sign.signatures {
		let listed = step
			.passkeys
			.iter()
			.any(|p| p.credential_id == signature.protected.header.key_id);
		if !listed {
			return Err(Error::InvalidStep("unknown signer"));
		}
	}

	for passkey in &step.passkeys {
		check_new_passkey_signed(crypto, step, passkey).await?;
	}

	Ok(())
}

/// Append future steps to a chain. Their records are already in the chain,
/// since loading gets every record up front.
async fn append_future_steps<C: Crypto>(
	crypto: &C,
	chain: &mut Chain,
	future_steps: Vec<PackedStep>,
) -> () {
	for (i, step) in future_steps.iter().enumerate() {
		let result = chain
			.append(crypto, step.clone(), PasskeyRecords::default())
			.await;
		if let Err(error) = result {
			chain.rejected = future_steps.len() - i;
			chain.rejected_err = Some(error);
			break;
		}
	}

	()
}

/// Check if the current passkey is still trusted in the chain.
fn check_passkey_still_trusted(chain: &Chain, current_id: &[u8]) -> Result<()> {
	if !chain
		.trusted_passkeys()?
		.iter()
		.any(|p| p.credential_id == current_id)
	{
		return Err(Error::PasskeyNotTrusted(
			"this passkey was removed from the chain",
		));
	}
	Ok(())
}

/// Finds the step with the remembered hash
fn find_remembered_step(
	steps: &[PackedStep],
	passkey_records: &PasskeyRecords,
	remembered: &Hash,
) -> Option<usize> {
	steps.iter().position(|step| {
		ParsedStep::parse(step.clone(), passkey_records)
			.is_ok_and(|p| p.is_named_by(remembered))
	})
}
