use crate::{
	algorithms::{EncryptAlg, KeyAgreementAlg},
	cose::{self, encryption::Recipient, resources::Typ},
	deps::{clock::Clock, crypto::Crypto},
	hash::Hash,
	session_keys::{
		permit::{Permit, PermitData},
		resources::Result,
	},
	trusted_passkey_chain::Chain,
};

/// Writers only encrypt for the last step's passkeys and permits that still
/// check out: the backend's list may hold stale or forged ones. Returns the
/// `COSE_Encrypt`.
pub async fn encrypt_for_account_recipients<C: Crypto, K: Clock>(
	crypto: &C,
	clock: &K,
	chain: &Chain,
	permits: &[Permit],
	plaintext: &[u8],
	external_aad: &[u8],
) -> Result<Vec<u8>> {
	chain.check_writable()?;

	let verified_permits =
		filter_verified_permits(crypto, clock, chain, permits).await?;

	// a permit's kid is its hash, as the CBOR [alg, digest] bytes
	let permit_kids = verified_permits
		.iter()
		.map(|(hash, _)| hash.to_bytes())
		.collect::<std::result::Result<Vec<_>, _>>()?;

	let passkeys = chain.trusted_passkeys()?.iter().map(|passkey| Recipient {
		kid: passkey.credential_id(),
		public_key: passkey.ecdh_public_key(),
	});

	let sessions =
		verified_permits
			.iter()
			.zip(&permit_kids)
			.map(|((_, data), kid)| Recipient {
				kid,
				public_key: data.ecdh_public_key(),
			});

	let recipients: Vec<Recipient> = passkeys.chain(sessions).collect();

	let result = cose::encryption::encrypt(
		crypto,
		EncryptAlg::CURRENT,
		KeyAgreementAlg::CURRENT,
		Typ::EncryptedV1,
		&recipients,
		plaintext,
		external_aad,
	)
	.await?;

	Ok(result)
}

/// Filters permits that are valid and not expired.
async fn filter_verified_permits<C: Crypto, K: Clock>(
	crypto: &C,
	clock: &K,
	chain: &Chain,
	permits: &[Permit],
) -> Result<Vec<(Hash, PermitData)>> {
	let mut verified = Vec::new();
	for permit in permits {
		let hash = permit.hash()?;
		if verified.iter().any(|(h, _)| h == &hash) {
			continue;
		}
		if let Ok(data) =
			permit.verify_self(crypto, chain, &chain.head_hash()?).await
		{
			if data.expires_at() >= clock.now() {
				verified.push((hash, data));
			}
		}
	}
	Ok(verified)
}
