use crate::cose;
use crate::trusted_passkey_chain::resources::Result;
use crate::{deps::crypto::Crypto, trusted_passkey_chain::ChainSigner};

/// The unlocked chain data, containing the recipient private key and signer.
pub struct Unlocked {
	pub(super) signer: ChainSigner,
	pub(super) recipient_private_key: Vec<u8>,
}

impl Unlocked {
	pub(crate) fn new(
		signer: ChainSigner,
		recipient_private_key: Vec<u8>,
	) -> Self {
		Self {
			signer,
			recipient_private_key,
		}
	}

	pub fn signer(&self) -> &ChainSigner {
		&self.signer
	}

	pub async fn decrypt<C: Crypto>(
		&self,
		crypto: &C,
		bytes: &[u8],
		external_aad: &[u8],
	) -> Result<Vec<u8>> {
		let kid = self.signer.id();

		let result = cose::encryption::decrypt(
			crypto,
			bytes,
			cose::resources::Typ::EncryptedV1,
			kid,
			&self.recipient_private_key,
			external_aad,
		)
		.await?;

		Ok(result)
	}
}
