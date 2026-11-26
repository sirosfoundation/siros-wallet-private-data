use crate::{
	deps::{clock::Clock, crypto::Crypto},
	encryption::wrap_key,
	session_keys::{
		permit::{Permit, PermitData},
		resources::{Error, Result},
	},
	trusted_passkey_chain::{Chain, Passkey},
};

/// Writers only wrap for the last step's passkeys and permits that still
/// check out: the backend's list may hold stale or forged ones.
pub async fn wrap_key_for_account_recipients<C: Crypto, K: Clock>(
	crypto: &C,
	clock: &K,
	chain: &Chain,
	permits: &[Permit],
	content_key: &[u8],
) -> Result<WrappedKeys> {
	let content_key: &[u8; 32] = content_key
		.try_into()
		.map_err(|_| Error::InvalidInput("content key must be 32 bytes"))?;

	chain.check_writable()?;

	let verified_permits =
		filter_verified_permits(crypto, clock, chain, permits).await?;

	let ephemeral_keypair = crypto.ecdh_generate().await?;

	let passkeys = chain
		.trusted_passkeys()?
		.iter()
		.map(|p| (p.credential_id().clone(), p.ecdh_public_key().as_slice()));

	let wrapped_passkeys =
		wrap_for_each(crypto, passkeys, &ephemeral_keypair.private, content_key)
			.await?
			.into_iter()
			.map(|(credential_id, wrapped_key)| WrappedPasskey {
				credential_id,
				wrapped_key,
			})
			.collect();

	let permits = verified_permits
		.iter()
		.map(|(hash, data)| (*hash, data.ecdh_public_key().as_slice()));

	let wrapped_permits =
		wrap_for_each(crypto, permits, &ephemeral_keypair.private, content_key)
			.await?
			.into_iter()
			.map(|(permit_hash, wrapped_key)| WrappedPermit {
				permit_hash,
				wrapped_key,
			})
			.collect();

	Ok(WrappedKeys {
		ephemeral_public_key: ephemeral_keypair.public,
		wrapped_passkeys,
		wrapped_permits,
	})
}

/// Filters permits that are valid and not expired.
async fn filter_verified_permits<C: Crypto, K: Clock>(
	crypto: &C,
	clock: &K,
	chain: &Chain,
	permits: &[Permit],
) -> Result<Vec<([u8; 32], PermitData)>> {
	let mut verified = Vec::new();
	for permit in permits {
		if verified.iter().any(|(h, _)| h == &permit.hash()) {
			continue;
		}
		if let Ok(data) =
			permit.verify_self(crypto, chain, &chain.head_hash()?).await
		{
			if data.expires_at() >= clock.now() {
				verified.push((permit.hash(), data));
			}
		}
	}
	Ok(verified)
}

/// Wraps `content_key` for each (id, public key) pair, keeping the id with
/// its wrapped key.
async fn wrap_for_each<C: Crypto, Id>(
	crypto: &C,
	recipients: impl IntoIterator<Item = (Id, &[u8])>,
	ephemeral_private_key: &[u8],
	content_key: &[u8],
) -> Result<Vec<(Id, Vec<u8>)>> {
	let mut wrapped = Vec::new();
	for (id, public_key) in recipients {
		let key =
			wrap_key(crypto, public_key, ephemeral_private_key, content_key).await?;
		wrapped.push((id, key));
	}
	Ok(wrapped)
}

pub struct WrappedKeys {
	pub ephemeral_public_key: Vec<u8>,
	pub wrapped_passkeys: Vec<WrappedPasskey>,
	pub wrapped_permits: Vec<WrappedPermit>,
}

pub struct WrappedPasskey {
	pub credential_id: Vec<u8>,
	pub wrapped_key: Vec<u8>,
}

pub struct WrappedPermit {
	pub permit_hash: [u8; 32],
	pub wrapped_key: Vec<u8>,
}
