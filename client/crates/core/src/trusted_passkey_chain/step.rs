use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::passkey::Passkey;
use crate::{
	deps::crypto::Crypto,
	trusted_passkey_chain::{
		ChainSigner,
		resources::{Error, Result},
	},
};

pub const STEP_VERSION_1: u8 = 1;

/// Construct a chain step
pub(super) async fn build_step<C: Crypto>(
	crypto: &C,
	body: &StepBody,
	signers: &[ChainSigner],
) -> Result<PackedStep> {
	let mut body_bytes = Vec::new();
	ciborium::ser::into_writer(body, &mut body_bytes)
		.map_err(|e| Error::Internal(e.to_string()))?;

	let mut signatures = Vec::new();
	for signer in signers {
		let sig = signer.sign_step(crypto, &body_bytes).await?;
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
	pub(super) packed: PackedStep,
	pub(super) body: StepBody,
	pub(super) hash: [u8; 32],
}

impl ParsedStep {
	/// Parse a packed step into a parsed step
	pub fn parse(packed: PackedStep) -> Result<ParsedStep> {
		let body = ciborium::from_reader(packed.body.as_slice())
			.map_err(|_| Error::InvalidStep("can't read step body"))?;
		let hash = Sha256::digest(&packed.body);

		Ok(ParsedStep {
			packed,
			body,
			hash: hash.into(),
		})
	}

	/// Get the signer ids of this step
	pub fn signer_ids(&self) -> HashSet<Vec<u8>> {
		self.packed.signer_ids()
	}

	/// Get the passkeys of this step
	pub fn passkeys(&self) -> &[Passkey] {
		&self.body.passkeys
	}
}

#[derive(Serialize, Deserialize, Clone)]
pub struct PackedStep {
	#[serde(with = "serde_bytes")]
	pub(super) body: Vec<u8>,
	pub(super) signatures: Vec<Signature>,
}

impl PackedStep {
	/// Deserialize from bytes
	pub fn from_bytes(bytes: &[u8]) -> Result<PackedStep> {
		let result = ciborium::from_reader(bytes)
			.map_err(|_| Error::InvalidStep("can't read step"))?;
		Ok(result)
	}

	/// Serialize to bytes
	pub fn to_bytes(&self) -> Result<Vec<u8>> {
		let mut bytes = Vec::new();
		ciborium::into_writer(self, &mut bytes)
			.map_err(|e| Error::Internal(e.to_string()))?;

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

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Signature {
	#[serde(with = "serde_bytes")]
	pub(super) credential_id: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) sig: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct StepBody {
	#[serde(default)]
	pub(super) version: u8,
	pub(super) prev: Option<[u8; 32]>,
	pub(super) passkeys: Vec<Passkey>,
}
