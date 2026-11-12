use std::collections::HashSet;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::deps::crypto::Crypto;

pub struct Chain {
	steps: Vec<ParsedStep>,
}

impl Chain {
	/// Checks `step` against the last step and adds it. On error the chain is unchanged.
	pub async fn append<C: Crypto>(
		&mut self,
		crypto: &C,
		step: PackedStep,
	) -> Result<()> {
		let Some(last_step) = self.steps.last() else {
			bail!("no last step")
		};

		let parsed = ParsedStep::parse(step)?;

		check_passkey_list(&parsed)?;
		check_link(last_step, &parsed)?;

		let new_passkey = new_passkey(last_step, &parsed)?;
		if let Some(new_passkey) = &new_passkey {
			check_new_passkey_signed(crypto, &parsed, new_passkey).await?;
		}

		check_signed_by_last_step(crypto, last_step, &parsed, &new_passkey).await?;

		self.steps.push(parsed);

		Ok(())
	}
}

fn check_passkey_list(step: &ParsedStep) -> Result<()> {
	if step.body.passkeys.is_empty() {
		bail!("no passkeys in step body, at least one required");
	}

	let mut seen = HashSet::new();
	for p in &step.body.passkeys {
		if !seen.insert(&p.credential_id) {
			bail!("duplicate passkeys are not allowed in step body");
		}
	}

	Ok(())
}

fn check_link(prev: &ParsedStep, next: &ParsedStep) -> Result<()> {
	// reject if prev is missing for non-first step
	if next.body.prev.is_none() {
		bail!("missing prev hash in step body");
	}

	// reject a mismatched prev hash
	if next.body.prev != Some(prev.hash) {
		bail!("invalid prev hash in step body");
	}
	Ok(())
}

fn new_passkey(
	prev: &ParsedStep,
	next: &ParsedStep,
) -> Result<Option<Passkey>> {
	let new_passkeys = next
		.body
		.passkeys
		.iter()
		.filter(|passkey| {
			!prev
				.body
				.passkeys
				.iter()
				.any(|p| p.credential_id == passkey.credential_id)
		})
		.collect::<Vec<&Passkey>>();

	// reject if morethan one new passkey
	if new_passkeys.clone().len() > 1 {
		bail!("only one new passkey may be added at a time");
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
	let new_key_signing_key = &new_passkey.signing_public_key;
	let new_key_signature = next
		.packed
		.signatures
		.iter()
		.find(|s| s.credential_id == new_passkey.credential_id);

	if new_key_signing_key.is_empty() {
		bail!("new key missing");
	}

	match new_key_signature {
		Some(signature) => {
			let verified = crypto
				.verify(&new_key_signing_key, &next.packed.body, &signature.sig)
				.await?;

			if verified == false {
				bail!("new passkey did not sign");
			}
		}
		None => bail!("new key not signed"),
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
			bail!("unknown signer");
		};

		let current_public_key = &passkey.signing_public_key;

		let verified = crypto
			.verify(&current_public_key, &next.packed.body, &signature.sig)
			.await?;
		if !verified {
			bail!("signed by wrong key");
		}

		signed_by_last_step += 1;
	}

	if signed_by_last_step == 0 {
		bail!("no valid signatures");
	}

	Ok(())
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
	todo!()
}

/// Create a new chain with the first passkey
pub async fn create_chain<C: Crypto>(
	crypto: &C,
	passkey: Passkey,
	signing_key: &[u8],
) -> Result<(Chain, PackedStep)> {
	let credential_id = passkey.credential_id.clone();
	let step_body = StepBody {
		prev: None,
		passkeys: vec![passkey],
	};
	let signer = Signer::new(credential_id, signing_key.to_vec());

	let step = build_step(crypto, &step_body, &[signer]).await?;

	let packed_step = PackedStep::from_bytes(&step.to_bytes()?)?;
	let parsed_step = ParsedStep::parse(packed_step)?;

	let chain = Chain {
		steps: vec![parsed_step],
	};

	Ok((chain, step))
}

/// Create a new step adding a passkey based on an existing chain
pub async fn create_next_step_adding_passkey<C: Crypto>(
	crypto: &C,
	chain: &Chain,
	passkey: Passkey,
	existing_signer: Signer,
	new_signing_key: &[u8],
) -> Result<PackedStep> {
	let last_step = chain.steps.last().context("chain has no steps")?;

	let last_hash = last_step.hash;

	let mut passkeys = last_step.body.passkeys.clone();
	passkeys.push(passkey.clone());

	let step_body = StepBody {
		prev: Some(last_hash),
		passkeys,
	};

	let new_signer =
		Signer::new(passkey.credential_id.clone(), new_signing_key.to_vec());

	let step =
		build_step(crypto, &step_body, &[existing_signer, new_signer]).await?;

	Ok(step)
}

/// Create a new step removing a passkey based on an existing chain
pub async fn create_next_step_removing_passkey<C: Crypto>(
	crypto: &C,
	chain: &Chain,
	id: &[u8],
	signer: Signer,
) -> Result<PackedStep> {
	let last_step = chain.steps.last().context("chain has no steps")?;

	let last_hash = last_step.hash;

	let mut passkeys = last_step.body.passkeys.clone();

	passkeys.retain(|p| p.credential_id != id);

	if passkeys.len() == last_step.body.passkeys.len() {
		bail!("passkey not found");
	}
	if passkeys.is_empty() {
		bail!("cant remove the last passkey");
	}

	let step_body = StepBody {
		prev: Some(last_hash),
		passkeys,
	};

	let step = build_step(crypto, &step_body, &[signer]).await?;

	Ok(step)
}

/// Construct a chain step
async fn build_step<C: Crypto>(
	crypto: &C,
	body: &StepBody,
	signers: &[Signer],
) -> Result<PackedStep> {
	let mut body_bytes = Vec::new();
	ciborium::ser::into_writer(body, &mut body_bytes)?;

	let mut signatures = Vec::new();
	for signer in signers {
		let sig = crypto.sign(&signer.key, &body_bytes).await?;
		signatures.push(Signature {
			credential_id: signer.id.clone(),
			sig,
		});
	}

	Ok(PackedStep {
		body: body_bytes,
		signatures,
	})
}

/// A step in the trusted passkey chain
pub struct ParsedStep {
	packed: PackedStep,
	body: StepBody,
	hash: [u8; 32],
}

impl ParsedStep {
	pub fn parse(packed: PackedStep) -> Result<ParsedStep> {
		let body = ciborium::from_reader(packed.body.as_slice())?;
		let hash = Sha256::digest(&packed.body);

		Ok(ParsedStep {
			packed,
			body,
			hash: hash.into(),
		})
	}

	pub fn signer_ids(&self) -> HashSet<Vec<u8>> {
		self.packed.signer_ids()
	}
}

#[derive(Serialize, Deserialize)]
pub struct PackedStep {
	#[serde(with = "serde_bytes")]
	body: Vec<u8>,
	signatures: Vec<Signature>,
}

impl PackedStep {
	/// Deserialize from bytes
	pub fn from_bytes(bytes: &[u8]) -> Result<PackedStep> {
		let result = ciborium::from_reader(bytes)?;
		Ok(result)
	}

	/// Serialize to bytes
	pub fn to_bytes(&self) -> Result<Vec<u8>> {
		let mut bytes = Vec::new();
		ciborium::into_writer(self, &mut bytes)?;

		Ok(bytes)
	}

	pub fn signer_ids(&self) -> HashSet<Vec<u8>> {
		self
			.signatures
			.iter()
			.map(|s| s.credential_id.clone())
			.collect::<HashSet<Vec<u8>>>()
	}
}

#[derive(Serialize, Deserialize)]
pub struct StepBody {
	prev: Option<[u8; 32]>,
	passkeys: Vec<Passkey>,
}

pub struct Signer {
	id: Vec<u8>,
	key: Vec<u8>,
}

impl Signer {
	pub fn new(id: Vec<u8>, key: Vec<u8>) -> Self {
		Self { id, key }
	}
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Signature {
	#[serde(with = "serde_bytes")]
	credential_id: Vec<u8>,

	#[serde(with = "serde_bytes")]
	sig: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Passkey {
	#[serde(with = "serde_bytes")]
	credential_id: Vec<u8>,

	#[serde(with = "serde_bytes")]
	prf_input: Vec<u8>,

	#[serde(with = "serde_bytes")]
	hkdf_input: Vec<u8>,

	#[serde(with = "serde_bytes")]
	signing_public_key: Vec<u8>,

	#[serde(with = "serde_bytes")]
	signing_private_key_encrypted: Vec<u8>,

	#[serde(with = "serde_bytes")]
	ecdh_public_key: Vec<u8>,

	#[serde(with = "serde_bytes")]
	ecdh_private_key_encrypted: Vec<u8>,
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::deps::crypto::KeyPair;
	use crate::deps::rust_crypto::RustCrypto;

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
				assert!(!crypto.verify(&keys.public, &tampered, sig).await.unwrap());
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
				let empty = Chain { steps: vec![] };

				let result = create_next_step_adding_passkey(
					&crypto,
					&empty,
					second,
					signer(1, &first_keys),
					&second_keys.private,
				)
				.await;

				assert!(result.is_err());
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

				assert!(result.is_err());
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

				assert!(result.is_err());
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
			assert!(ParsedStep::parse(garbage).is_err());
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
			assert!(PackedStep::from_bytes(b"nope").is_err());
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
					a.signer(),
					&b.keys.private,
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
					a.signer(),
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

				assert!(chain.append(&crypto, step).await.is_err());
			});
		}

		#[test]
		fn rejects_a_step_without_prev() {
			pollster::block_on(async {
				let crypto = crypto();
				let (mut chain, a) = chain_started_by(&crypto, 1).await;
				let b = member(&crypto, 2).await;
				let step = raw_step(&crypto, None, &[&a, &b], &[&a, &b]).await;

				assert!(chain.append(&crypto, step).await.is_err());
			});
		}

		#[test]
		fn rejects_a_step_signed_only_by_an_unknown_passkey() {
			pollster::block_on(async {
				let crypto = crypto();
				let (mut chain, a) = chain_started_by(&crypto, 1).await;
				let stranger = member(&crypto, 9).await;
				let prev = last_hash(&chain);
				let step =
					raw_step(&crypto, prev, &[&a, &stranger], &[&stranger]).await;

				assert!(chain.append(&crypto, step).await.is_err());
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

				assert!(chain.append(&crypto, step).await.is_err());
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

				assert!(chain.append(&crypto, step).await.is_err());
			});
		}

		#[test]
		fn rejects_a_signature_made_with_the_wrong_key() {
			pollster::block_on(async {
				let crypto = crypto();
				let (mut chain, a) = chain_started_by(&crypto, 1).await;
				let stranger = member(&crypto, 9).await;
				let posing_as_a = Signer::new(a.id(), stranger.keys.private.clone());
				let body = StepBody {
					prev: last_hash(&chain),
					passkeys: vec![a.entry(), stranger.entry()],
				};
				let step =
					build_step(&crypto, &body, &[posing_as_a, stranger.signer()])
						.await
						.unwrap();

				assert!(chain.append(&crypto, step).await.is_err());
			});
		}

		#[test]
		fn rejects_a_step_with_no_passkeys() {
			pollster::block_on(async {
				let crypto = crypto();
				let (mut chain, a) = chain_started_by(&crypto, 1).await;
				let step = raw_step(&crypto, last_hash(&chain), &[], &[&a]).await;

				assert!(chain.append(&crypto, step).await.is_err());
			});
		}

		#[test]
		fn rejects_a_step_listing_a_passkey_twice() {
			pollster::block_on(async {
				let crypto = crypto();
				let (mut chain, a) = chain_started_by(&crypto, 1).await;
				let step = raw_step(&crypto, last_hash(&chain), &[&a, &a], &[&a]).await;

				assert!(chain.append(&crypto, step).await.is_err());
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

				assert!(chain.append(&crypto, step).await.is_err());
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
					load_chain(&crypto, vec![s1, s2], &c.id(), &c.keys.public, None)
						.await;

				assert!(result.is_err());
			});
		}

		#[test]
		fn ignores_a_step_with_my_id_but_another_key() {
			pollster::block_on(async {
				let crypto = crypto();
				let c = member(&crypto, 3).await;
				let stranger = member(&crypto, 9).await;
				let fake_c = Member {
					entry: Passkey {
						credential_id: c.id(),
						..stranger.entry()
					},
					keys: KeyPair {
						private: stranger.keys.private.clone(),
						public: stranger.keys.public.clone(),
					},
				};
				let s1 = raw_step(&crypto, None, &[&fake_c], &[&fake_c]).await;

				let result =
					load_chain(&crypto, vec![s1], &c.id(), &c.keys.public, None).await;

				assert!(result.is_err());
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
		fn rejects_a_chain_missing_the_step_i_verified_before() {
			pollster::block_on(async {
				let crypto = crypto();
				let (mut steps, _, _, c) = proposal_example(&crypto).await;
				let remembered = Some(hash(&steps[3]));
				steps.truncate(3);

				let result =
					load_chain(&crypto, steps, &c.id(), &c.keys.public, remembered).await;

				assert!(result.is_err());
			});
		}
	}

	// ==================================================================
	// Helpers
	// ==================================================================

	fn crypto() -> RustCrypto {
		RustCrypto::new(&[0; 32])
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
			signing_public_key: vec![id; 65],
			signing_private_key_encrypted: vec![id; 60],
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
	async fn passkey_with_keys(
		crypto: &RustCrypto,
		id: u8,
	) -> (Passkey, KeyPair) {
		let keys = crypto.sign_generate().await.unwrap();
		let mut entry = passkey(id);
		entry.signing_public_key = keys.public.clone();
		(entry, keys)
	}

	fn signer(id: u8, keys: &KeyPair) -> Signer {
		Signer::new(vec![id; 16], keys.private.clone())
	}

	/// A new chain with passkey 1, the step it returned, and passkey 1's keys.
	async fn one_passkey_chain(
		crypto: &RustCrypto,
	) -> (Chain, PackedStep, KeyPair) {
		let (first, keys) = passkey_with_keys(crypto, 1).await;
		let (chain, packed) =
			create_chain(crypto, first, &keys.private).await.unwrap();
		(chain, packed, keys)
	}

	/// A one-passkey chain and the parsed step adding passkey 2 to it.
	async fn adding_step(
		crypto: &RustCrypto,
	) -> (Chain, ParsedStep, KeyPair, KeyPair) {
		let (chain, _, first_keys) = one_passkey_chain(crypto).await;
		let (second, second_keys) = passkey_with_keys(crypto, 2).await;
		let packed = create_next_step_adding_passkey(
			crypto,
			&chain,
			second,
			signer(1, &first_keys),
			&second_keys.private,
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
	async fn two_passkey_chain(crypto: &RustCrypto) -> (Chain, KeyPair) {
		let (mut chain, step, first_keys, _) = adding_step(crypto).await;
		// Chain::append isn't written yet.
		chain.steps.push(step);
		(chain, first_keys)
	}

	/// A two-passkey chain and the parsed step where passkey 1 removes passkey 2.
	async fn removing_step(crypto: &RustCrypto) -> (Chain, ParsedStep, KeyPair) {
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
		crypto: &RustCrypto,
		keys: &KeyPair,
		step: &ParsedStep,
		signature: usize,
	) -> bool {
		let sig = &step.packed.signatures[signature].sig;
		crypto
			.verify(&keys.public, &step.packed.body, sig)
			.await
			.unwrap()
	}

	/// A passkey with real signing keys, for building chains by hand.
	struct Member {
		entry: Passkey,
		keys: KeyPair,
	}

	impl Member {
		fn entry(&self) -> Passkey {
			self.entry.clone()
		}

		fn id(&self) -> Vec<u8> {
			self.entry.credential_id.clone()
		}

		fn signer(&self) -> Signer {
			Signer::new(self.id(), self.keys.private.clone())
		}
	}

	async fn member(crypto: &RustCrypto, id: u8) -> Member {
		let (entry, keys) = passkey_with_keys(crypto, id).await;
		Member { entry, keys }
	}

	async fn chain_started_by(crypto: &RustCrypto, id: u8) -> (Chain, Member) {
		let first = member(crypto, id).await;
		let (chain, _) = create_chain(crypto, first.entry(), &first.keys.private)
			.await
			.unwrap();
		(chain, first)
	}

	/// Any step, valid or not, the way a malicious backend could make one.
	async fn raw_step(
		crypto: &RustCrypto,
		prev: Option<[u8; 32]>,
		listed: &[&Member],
		signed_by: &[&Member],
	) -> PackedStep {
		let body = StepBody {
			prev,
			passkeys: listed.iter().map(|m| m.entry()).collect(),
		};
		let signers: Vec<Signer> = signed_by.iter().map(|m| m.signer()).collect();
		build_step(crypto, &body, &signers).await.unwrap()
	}

	/// The proposal's example: A starts, B joins, C joins, B is removed.
	async fn proposal_example(
		crypto: &RustCrypto,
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
}
