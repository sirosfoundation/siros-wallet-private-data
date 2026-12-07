use ciborium::Value;
use coset::Label;

use crate::{
	cose::{
		self,
		keys::PublicKey,
		resources::{PAYLOAD_HASH_ALG, Typ},
		signing::{check_hash_envelope, verify_sign1},
		header_value,
	},
	deps::{clock::Clock, crypto::Crypto},
	hash::Hash,
	session_keys::{
		keys::Keys,
		permit::{Permit, PermitData},
		resources::{Error, Result},
	},
	trusted_passkey_chain::Chain,
};

const HEADER_STEP_HASH_LABEL: i64 = -65537;
const HEADER_PERMIT_HASH_LABEL: i64 = -65538;

pub struct DataSignature {
	pub signature: Vec<u8>,
	pub step_hash: Hash,
}

/// Signs `data` with the session key, under the chain's last step. Refuses
/// when the chain has rejected steps, when `permit` isn't for `keys`, isn't
/// signed by its passkey or has expired, or when that passkey is no longer
/// in the last step.
pub async fn sign<C: Crypto, K: Clock>(
	crypto: &C,
	clock: &K,
	chain: &Chain,
	keys: &Keys,
	permit: &Permit,
	data: &[u8],
) -> Result<DataSignature> {
	// refuse if not writable
	chain.check_writable()?;

	// refuse if permit doesn't match the keys
	if !permit.matches(keys)? {
		return Err(Error::InvalidPermit("permit mismatch"));
	}

	let permit_data = permit.data()?;

	// refuse if permit is expired
	if permit_data.expires_at() < clock.now() {
		return Err(Error::PermitExpired);
	}

	// refuse if passkey is no longer in last step
	let credential_id = permit_data.credential_id();
	let step_hash = chain.head_hash()?;
	let passkey = chain.passkey_in_step(&step_hash, credential_id);
	if passkey.is_none() {
		return Err(Error::PasskeyNotTrusted("credential not in last step"));
	}

	permit.verify_self(crypto, chain, &step_hash).await?;

	let permit_hash = permit.hash()?;

	let headers = hashes_to_header(&step_hash, &permit_hash)?;

	let data_hash = Hash::new(data);

	// Sign the data
	let result = cose::signing::create_hash_envelope(
		crypto,
		keys.sign_alg(),
		Typ::DataV1,
		headers,
		&data_hash,
		keys.signing_private_key(),
	)
	.await?;

	Ok(DataSignature {
		signature: result,
		step_hash,
	})
}

/// Checks that the session key in `permit` signed `data` under the step named
/// in the envelope, and that a passkey in that step signed the permit. Returns
/// what the permit says, so the caller knows which passkey's session wrote it,
/// and the step hash. Doesn't check expiry, so old objects keep working.
/// Callers must still reject objects naming a step older than one they've
/// already accepted.
pub async fn verify<C: Crypto>(
	crypto: &C,
	chain: &Chain,
	permit: &Permit,
	envelope_bytes: &[u8],
	data: &[u8],
) -> Result<(PermitData, Hash)> {
	let sign1 = cose::signing::parse_sign1(envelope_bytes, Typ::DataV1)?;
	let (step_hash, permit_hash) =
		hashes_from_header_rest(&sign1.protected.header.rest)?;

	if permit.hash()? != permit_hash {
		return Err(Error::InvalidPermit("permit hash mismatch"));
	}

	let alg = header_value(&sign1.protected.header, PAYLOAD_HASH_ALG)
		.ok_or(Error::InvalidInput("no hash alg header"))?
		.deserialized::<i64>()
		.map_err(|_| Error::InvalidInput("malformed hash alg header"))?;

	let permit_data = permit.verify_self(crypto, chain, &step_hash).await?;

	let hash = Hash::of(alg, data)?;

	check_hash_envelope(&sign1, &hash)?;

	let PublicKey::Ec2(_, public_key_bytes) = permit_data.signing_public_key();

	verify_sign1(crypto, &sign1, public_key_bytes).await?;

	Ok((permit_data, step_hash))
}

fn hashes_to_header(
	step_hash: &Hash,
	permit_hash: &Hash,
) -> Result<Vec<(i64, Value)>> {
	let mut out = Vec::new();

	for (label, hash) in [
		(HEADER_STEP_HASH_LABEL, step_hash),
		(HEADER_PERMIT_HASH_LABEL, permit_hash),
	] {
		let value = Value::serialized(hash)
			.map_err(|_| Error::Internal("failed to serialize hash".into()))?;
		out.push((label, value));
	}

	Ok(out)
}

fn hashes_from_header_rest(rest: &[(Label, Value)]) -> Result<(Hash, Hash)> {
	let mut step_hash = None;
	let mut permit_hash = None;

	for (l, v) in rest {
		if *l == Label::Int(HEADER_STEP_HASH_LABEL) {
			step_hash = Some(
				v.deserialized::<Hash>()
					.map_err(|_| Error::InvalidInput("malformed step hash header"))?,
			);
		}
		if *l == Label::Int(HEADER_PERMIT_HASH_LABEL) {
			permit_hash = Some(
				v.deserialized::<Hash>()
					.map_err(|_| Error::InvalidInput("malformed permit hash header"))?,
			);
		}
	}

	Ok((
		step_hash.ok_or(Error::InvalidInput("missing step hash"))?,
		permit_hash.ok_or(Error::InvalidInput("missing permit hash"))?,
	))
}
