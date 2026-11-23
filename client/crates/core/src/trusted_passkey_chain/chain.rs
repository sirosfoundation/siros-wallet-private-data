use sha2::{Digest, Sha256};
use std::collections::HashSet;

use super::passkey::Passkey;
use super::step::{PackedStep, ParsedStep, StepBody, build_step};
use crate::deps::crypto::Crypto;
use crate::trusted_passkey_chain::passkey::{
	SIGN_DATA_LABEL, step_signed_bytes,
};
use crate::trusted_passkey_chain::resources::{Error, Result};
use crate::trusted_passkey_chain::{ChainSigner, DataSigner, PasskeySigners};

#[derive(Default)]
pub struct Chain {
	pub(super) steps: Vec<ParsedStep>,
	pub(super) rejected: usize,
	pub(super) rejected_err: Option<Error>,
}

impl Chain {
	fn from_steps(steps: Vec<PackedStep>) -> Result<Self> {
		let parsed = steps
			.into_iter()
			.map(ParsedStep::parse)
			.collect::<Result<Vec<ParsedStep>>>()?;

		// walk backwards to check links
		for i in (1..parsed.len()).rev() {
			check_link(&parsed[i - 1], &parsed[i])?;
		}

		Ok(Self {
			steps: parsed,
			..Default::default()
		})
	}

	/// Checks `step` against the last step and adds it. On error the chain is unchanged.
	pub async fn append<C: Crypto>(
		&mut self,
		crypto: &C,
		step: PackedStep,
	) -> Result<()> {
		let Some(last_step) = self.steps.last() else {
			return Err(Error::Internal("no last step".into()));
		};

		self.check_writable()?;

		let parsed = ParsedStep::parse(step)?;

		check_new_step(crypto, last_step, &parsed).await?;

		self.steps.push(parsed);

		Ok(())
	}

	/// The passkeys in the last step of the chain
	pub fn trusted_passkeys(&self) -> Result<&[Passkey]> {
		let step = self
			.steps
			.last()
			.ok_or_else(|| Error::Internal("no steps".into()))?;
		Ok(&step.body.passkeys)
	}

	pub fn is_trusted_signer(&self, signer: &ChainSigner) -> bool {
		self
			.trusted_passkeys()
			.map_or(false, |p| p.iter().any(|pk| pk.credential_id == signer.id))
	}

	/// The hash of the last step
	pub fn head_hash(&self) -> Result<[u8; 32]> {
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

	/// Lookup a step by hash
	pub fn step_by_hash(&self, hash: &[u8; 32]) -> Option<&ParsedStep> {
		self.steps.iter().find(|s| &s.hash == hash)
	}

	/// Get a passkey from a step by hash
	pub fn passkey_in_step(
		&self,
		hash: &[u8; 32],
		credential_id: &[u8],
	) -> Option<&Passkey> {
		let step = self.step_by_hash(hash)?;
		step
			.body
			.passkeys
			.iter()
			.find(|p| p.credential_id == credential_id)
	}

	/// Signs `data` under the last step. The step's hash is part of the signed
	/// bytes, so the signature can't be moved to another step.
	pub async fn sign<C: Crypto>(
		&self,
		crypto: &C,
		signer: &DataSigner,
		data: &[u8],
	) -> Result<DataSignature> {
		self.check_writable()?;

		let step_hash = self.head_hash()?;
		if !self
			.trusted_passkeys()?
			.iter()
			.any(|p| p.credential_id == signer.id)
		{
			return Err(Error::PasskeyNotTrusted(
				"this passkey is no longer trusted",
			));
		}

		let signed = [&step_hash[..], data].concat();
		let signature = signer.sign(crypto, &signed).await?;

		Ok(DataSignature {
			signature,
			credential_id: signer.id.clone(),
			step_hash,
		})
	}

	/// Checks a signature made by `sign` with the signer's key from the step
	/// `step_hash` names. Callers must still reject objects naming a step older
	/// than one they've already accepted.
	pub async fn verify<C: Crypto>(
		&self,
		crypto: &C,
		data: &[u8],
		signature: &[u8],
		credential_id: &[u8],
		step_hash: &[u8; 32],
	) -> Result<bool> {
		let Some(passkey) = self.passkey_in_step(step_hash, credential_id) else {
			return Ok(false);
		};

		let data = [SIGN_DATA_LABEL, &step_hash[..], data].concat();

		Ok(
			crypto
				.verify(&passkey.data_signing_public_key, &data, signature)
				.await?,
		)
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

/// Create a new chain with the first passkey
pub async fn create_chain<C: Crypto>(
	crypto: &C,
	passkey: Passkey,
	signer: ChainSigner,
) -> Result<(Chain, PackedStep)> {
	let step_body = StepBody {
		prev: None,
		passkeys: vec![passkey],
	};

	let step = build_step(crypto, &step_body, &[signer]).await?;

	let packed_step = PackedStep::from_bytes(&step.to_bytes()?)?;
	let parsed_step = ParsedStep::parse(packed_step)?;

	let chain = Chain {
		steps: vec![parsed_step],
		..Default::default()
	};

	Ok((chain, step))
}

/// Finds my passkey in `steps` and unlocks it. Only an entry made with my PRF
/// output unlocks, so an entry forged under my credential ID is skipped.
pub async fn unlock_passkey<C: Crypto>(
	crypto: &C,
	steps: &[PackedStep],
	credential_id: &[u8],
	prf_output: &[u8],
) -> Result<(Passkey, PasskeySigners, Vec<u8>)> {
	for step in steps {
		let Ok(parsed) = ParsedStep::parse(step.clone()) else {
			continue;
		};
		let Some(passkey) = parsed
			.body
			.passkeys
			.into_iter()
			.find(|p| p.credential_id == credential_id)
		else {
			continue;
		};
		if let Ok((signers, ecdh_private_key)) =
			passkey.unlock(crypto, prf_output).await
		{
			return Ok((passkey, signers, ecdh_private_key));
		}
	}

	return Err(Error::UnlockFailed("no passkey found"));
}

/// Walks `steps` from the step my passkey signed when joining, and stops at the
/// first step that fails the checks.
pub async fn load_chain<C: Crypto>(
	crypto: &C,
	steps: Vec<PackedStep>,
	current_id: &[u8],
	current_public_key: &[u8],
	remembered: Option<[u8; 32]>,
) -> Result<Chain> {
	// 1. where did current passkey join?
	let join_step =
		find_join_step(crypto, &steps, current_id, current_public_key).await?;
	// 2. start chain from that step
	let past_steps = steps[..join_step].to_vec();
	let current_step = steps[join_step].clone();
	let future_steps = steps[join_step + 1..].to_vec();

	let mut chain = Chain::from_steps(past_steps)?;

	append_join_step(crypto, &mut chain, &current_step).await?;

	// 3. call chain.append() for each later step.
	append_future_steps(crypto, &mut chain, future_steps).await;

	// 4. rollback check, if needed
	if let Some(remembered) = remembered {
		let step_with_remembered =
			chain.steps.iter().find(|step| step.hash == remembered);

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
	current_id: &[u8],
	remembered: [u8; 32],
) -> Result<Chain> {
	// 1. find the remembered step
	let remembered_step =
		find_remembered_step(&steps, &remembered).ok_or(Error::RollbackDetected)?;
	let remembered_and_past_steps = steps[..remembered_step + 1].to_vec();
	let future_steps = steps[remembered_step + 1..].to_vec();

	// 2. use from_steps for everything up to and including it
	let mut chain = Chain::from_steps(remembered_and_past_steps)?;

	// 3. append the rest
	append_future_steps(crypto, &mut chain, future_steps).await;

	// 4. am i still trusted?
	check_passkey_still_trusted(&chain, current_id)?;

	Ok(chain)
}

/// Create a new step adding a passkey based on an existing chain
pub async fn create_next_step_adding_passkey<C: Crypto>(
	crypto: &C,
	chain: &Chain,
	passkey: Passkey,
	existing_signer: ChainSigner,
	new_signer: ChainSigner,
) -> Result<PackedStep> {
	chain.check_writable()?;

	let last_step = chain
		.steps
		.last()
		.ok_or(Error::Internal("chain has no steps".into()))?;

	let last_hash = last_step.hash;

	let mut passkeys = last_step.body.passkeys.clone();
	passkeys.push(passkey.clone());

	let step_body = StepBody {
		prev: Some(last_hash),
		passkeys,
	};

	let step =
		build_step(crypto, &step_body, &[existing_signer, new_signer]).await?;

	// validate new step
	check_new_step(crypto, last_step, &ParsedStep::parse(step.clone())?).await?;

	Ok(step)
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

	let mut passkeys = last_step.body.passkeys.clone();

	passkeys.retain(|p| p.credential_id != id);

	if passkeys.len() == last_step.body.passkeys.len() {
		return Err(Error::InvalidInput("passkey not found"));
	}
	if passkeys.is_empty() {
		return Err(Error::InvalidInput("cant remove the last passkey"));
	}

	let step_body = StepBody {
		prev: Some(last_hash),
		passkeys,
	};

	let step = build_step(crypto, &step_body, &[signer]).await?;

	check_new_step(crypto, last_step, &ParsedStep::parse(step.clone())?).await?;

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
	if step.body.passkeys.is_empty() {
		return Err(Error::InvalidStep("no passkeys in step body"));
	}

	let mut seen = HashSet::new();
	for p in &step.body.passkeys {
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

	// reject a mismatched prev hash
	if next.body.prev != Some(prev.hash) {
		return Err(Error::InvalidStep("invalid prev hash"));
	}
	Ok(())
}

fn new_passkey(
	prev: &ParsedStep,
	next: &ParsedStep,
) -> Result<Option<Passkey>> {
	for passkey in &next.body.passkeys {
		let same_id = prev
			.body
			.passkeys
			.iter()
			.find(|p| p.credential_id == passkey.credential_id);
		if same_id.is_some_and(|p| p != passkey) {
			return Err(Error::InvalidStep("existing passkey changed"));
		}
	}

	let new_passkeys = next
		.body
		.passkeys
		.iter()
		.filter(|passkey| !prev.body.passkeys.contains(passkey))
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
	let new_key_signing_key = &new_passkey.chain_signing_public_key;
	let new_key_signature = next
		.packed
		.signatures
		.iter()
		.find(|s| s.credential_id == new_passkey.credential_id);

	if new_key_signing_key.is_empty() {
		return Err(Error::InvalidStep("new key missing"));
	}

	match new_key_signature {
		Some(signature) => {
			let verified = crypto
				.verify(
					&new_key_signing_key,
					&step_signed_bytes(&next.packed.body),
					&signature.sig,
				)
				.await?;

			if verified == false {
				return Err(Error::InvalidStep("new passkey did not sign"));
			}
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
	let known_passkeys = prev.body.passkeys.clone();
	let mut signed_by_last_step = 0;
	for signature in &next.packed.signatures {
		if let Some(new_passkey) = new_passkey {
			if new_passkey.credential_id == signature.credential_id {
				continue;
			}
		}

		let Some(passkey) = known_passkeys
			.iter()
			.find(|p| p.credential_id == signature.credential_id)
		else {
			return Err(Error::InvalidStep("unknown signer"));
		};

		let current_public_key = &passkey.chain_signing_public_key;

		let verified = crypto
			.verify(
				&current_public_key,
				&step_signed_bytes(&next.packed.body),
				&signature.sig,
			)
			.await?;
		if !verified {
			return Err(Error::InvalidStep("signed by wrong key"));
		}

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
	id: &[u8],
	public_key: &[u8],
) -> Result<usize> {
	for (index, step) in steps.iter().enumerate() {
		let Ok(parsed) = ParsedStep::parse(step.clone()) else {
			continue;
		};

		let step_passkey =
			parsed.body.passkeys.iter().find(|p| p.credential_id == id);

		match step_passkey {
			Some(_) => {
				let signature = step.signatures.iter().find(|s| s.credential_id == id);

				match signature {
					Some(sig) => {
						let verified = crypto
							.verify(public_key, &step_signed_bytes(&step.body), &sig.sig)
							.await?;
						if !verified {
							return Err(Error::InvalidStep("invalid signature"));
						}
						return Ok(index);
					}
					None => continue,
				}
			}
			None => continue,
		}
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
		chain.append(crypto, step.clone()).await?;

		return Ok(());
	}

	let parsed = ParsedStep::parse(step.to_owned())?;

	// is first step in chain.
	if !parsed.body.prev.is_none() {
		return Err(Error::InvalidStep("chain is empty but step has prev"));
	}

	check_passkey_list(&parsed)?;

	chain.steps.push(parsed);

	Ok(())
}

/// Append future steps to a chain.
async fn append_future_steps<C: Crypto>(
	crypto: &C,
	chain: &mut Chain,
	future_steps: Vec<PackedStep>,
) -> () {
	for (i, step) in future_steps.iter().enumerate() {
		let result = chain.append(crypto, step.clone()).await;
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
	remembered: &[u8; 32],
) -> Option<usize> {
	for (index, step) in steps.iter().enumerate() {
		let hash = Sha256::digest(&step.body);
		if hash.to_vec() == remembered {
			return Some(index);
		}
	}

	None
}

/// A signature over data, with the step it was made under.
pub struct DataSignature {
	pub signature: Vec<u8>,
	pub credential_id: Vec<u8>,
	pub step_hash: [u8; 32],
}
