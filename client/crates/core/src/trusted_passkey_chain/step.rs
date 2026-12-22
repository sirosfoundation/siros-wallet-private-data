use std::collections::HashSet;

use coset::{CoseSign, cbor::value::Value};
use serde::{Deserialize, Serialize};

use super::passkey::Passkey;
use crate::{
	cose::{
		resources::{CoseError, Typ},
		signing::{Signer, create_sign, parse_sign},
	},
	deps::crypto::Crypto,
	hash::Hash,
	trusted_passkey_chain::{
		ChainSigner,
		records::{PasskeyRecord, PasskeyRecords},
		resources::{Error, Result},
	},
};

/// Builds a step: the body is the payload of a `COSE_Sign`, with one
/// signature per signer.
pub(super) async fn build_step<C: Crypto>(
	crypto: &C,
	body: &StepBody,
	signers: &[ChainSigner],
) -> Result<PackedStep> {
	let mut payload = Vec::new();
	ciborium::ser::into_writer(body, &mut payload)
		.map_err(|e| Error::Internal(e.to_string()))?;

	let signers: Vec<Signer> = signers.iter().map(ChainSigner::signer).collect();
	let bytes =
		create_sign(crypto, Typ::StepV1, vec![], payload, &signers).await?;

	Ok(PackedStep { bytes })
}

/// A step in the trusted passkey chain
pub struct ParsedStep {
	pub(super) packed: PackedStep,
	pub(super) sign: CoseSign,
	pub(super) body: StepBody,
	pub(super) passkey_records: Vec<PasskeyRecord>,
	pub(super) hash: Hash,
	hash_input: Vec<u8>,
}

impl ParsedStep {
	/// Checks `typ` and each signature's `alg`, not the signatures: those are
	/// checked against the chain's passkeys.
	pub fn parse(
		packed: PackedStep,
		records: &PasskeyRecords,
	) -> Result<ParsedStep> {
		let sign = parse_step(&packed.bytes)?;

		let payload = sign
			.payload
			.as_deref()
			.ok_or(Error::InvalidStep("step has no body"))?;

		let body: StepBody = ciborium::from_reader(payload)
			.map_err(|_| Error::InvalidStep("can't read step body"))?;

		let hash_input = hash_input(&sign)?;
		let hash = Hash::new(&hash_input);

		let passkey_records = records.resolve(&body.passkey_records)?;

		Ok(ParsedStep {
			packed,
			sign,
			body,
			hash,
			hash_input,
			passkey_records,
		})
	}

	/// Whether `hash` names this step, whichever algorithm it was made with.
	pub(super) fn is_named_by(&self, hash: &Hash) -> bool {
		hash.matches(&self.hash_input)
	}

	/// Get the signer ids of this step
	pub fn signer_ids(&self) -> HashSet<Vec<u8>> {
		self
			.sign
			.signatures
			.iter()
			.map(|s| s.protected.header.key_id.clone())
			.collect()
	}

	/// The passkeys of this step, read from its records, in order
	pub fn passkeys(&self) -> impl Iterator<Item = &Passkey> {
		self.passkey_records.iter().map(PasskeyRecord::passkey)
	}
}

/// A step as stored and sent: the `COSE_Sign` bytes.
#[derive(Serialize, Deserialize, Clone)]
#[serde(transparent)]
pub struct PackedStep {
	#[serde(with = "serde_bytes")]
	pub(super) bytes: Vec<u8>,
}

impl PackedStep {
	/// Refuses anything that isn't a step, without checking signatures.
	pub fn from_bytes(bytes: &[u8]) -> Result<PackedStep> {
		parse_step(bytes)?;

		Ok(PackedStep {
			bytes: bytes.to_vec(),
		})
	}

	pub fn to_bytes(&self) -> Result<Vec<u8>> {
		Ok(self.bytes.clone())
	}
}

/// No `version`: the `typ` carries it. Unknown fields are refused, since
/// steps come from the backend.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepBody {
	pub(super) prev: Option<Hash>,
	pub(super) passkey_records: Vec<Hash>,
}

/// A step from an unknown version says so; anything else that isn't a step
/// is just invalid.
fn parse_step(bytes: &[u8]) -> Result<CoseSign> {
	parse_sign(bytes, Typ::StepV1).map_err(|e| match e {
		CoseError::UnsupportedVersion(version) => {
			Error::UnsupportedVersion(version)
		}
		_ => Error::InvalidStep("not a step"),
	})
}

/// What a step's hash covers: the protected header (so the `typ`, and with
/// it the version) and the body, but not the signatures, which can change
/// without the keys.
fn hash_input(sign: &CoseSign) -> Result<Vec<u8>> {
	let protected = sign
		.protected
		.original_data
		.clone()
		.ok_or(Error::Internal("step has no protected bytes".into()))?;

	let payload = sign.payload.clone().unwrap_or_default();

	let mut bytes = Vec::new();
	ciborium::ser::into_writer(
		&Value::Array(vec![Value::Bytes(protected), Value::Bytes(payload)]),
		&mut bytes,
	)
	.map_err(|e| Error::Internal(e.to_string()))?;

	Ok(bytes)
}
