use crate::{
	deps::{clock::Clock, crypto::Crypto},
	hash::Hash,
	session_keys::{
		keys::Keys,
		permit::{Permit, PermitData},
		resources::{Error, Result},
	},
	trusted_passkey_chain::Chain,
};

pub(crate) const DATA_SIGN_LABEL: &[u8] = b"wallet-data-v1";

pub(crate) fn data_signed_bytes(
	step_hash: &Hash,
	permit_hash: &Hash,
	data: &[u8],
) -> Result<Vec<u8>> {
	Ok(
		[
			DATA_SIGN_LABEL,
			data,
			&step_hash.to_bytes()?[..],
			&permit_hash.to_bytes()?[..],
		]
		.concat(),
	)
}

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

	// Sign the data
	let result = crypto
		.sign(
			keys.signing_private_key(),
			&data_signed_bytes(&step_hash, &permit.hash(), data)?,
		)
		.await?;

	Ok(DataSignature {
		signature: result,
		step_hash,
	})
}

/// Checks that the session key in `permit` signed `data` under `step_hash`,
/// and that a passkey in that step signed the permit. Returns what the permit
/// says, so the caller knows which passkey's session wrote it. Doesn't check
/// expiry, so old objects keep working. Callers must still reject objects
/// naming a step older than one they've already accepted.
pub async fn verify<C: Crypto>(
	crypto: &C,
	chain: &Chain,
	permit: &Permit,
	step_hash: &Hash,
	data: &[u8],
	signature: &[u8],
) -> Result<PermitData> {
	let permit_data = permit.verify_self(crypto, chain, step_hash).await?;

	let result = crypto
		.verify(
			permit_data.signing_public_key(),
			&data_signed_bytes(step_hash, &permit.hash(), data)?,
			signature,
		)
		.await?;

	if !result {
		return Err(Error::InvalidSignature("bad signature"));
	}

	Ok(permit_data)
}
