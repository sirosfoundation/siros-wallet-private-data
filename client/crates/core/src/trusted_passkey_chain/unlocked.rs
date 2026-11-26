use crate::encryption::unwrap_key;
use crate::trusted_passkey_chain::resources::{Error, Result};
use crate::{deps::crypto::Crypto, trusted_passkey_chain::ChainSigner};

/// The unlocked chain data, containing the ECDH private key and signer.
pub struct Unlocked {
	pub(super) signer: ChainSigner,
	pub(super) ecdh_private_key: Vec<u8>,
}

impl Unlocked {
	pub(crate) fn new(signer: ChainSigner, ecdh_private_key: Vec<u8>) -> Self {
		Self {
			signer,
			ecdh_private_key,
		}
	}

	pub fn signer(&self) -> &ChainSigner {
		&self.signer
	}

	pub async fn unwrap_key<C: Crypto>(
		&self,
		crypto: &C,
		ephemeral_public: &[u8],
		wrapped_key: &[u8],
	) -> Result<Vec<u8>> {
		let result = unwrap_key(
			crypto,
			&self.ecdh_private_key,
			ephemeral_public,
			wrapped_key,
		)
		.await
		.map_err(|_| Error::InvalidInput("can't unwrap the key"))?;

		Ok(result)
	}
}
