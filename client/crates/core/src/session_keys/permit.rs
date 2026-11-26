use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
	deps::{clock::Clock, crypto::Crypto},
	session_keys::{
		keys::Keys,
		resources::{Error, Result},
	},
	trusted_passkey_chain::{Chain, ChainSigner, permit_signed_bytes},
};

pub const PERMIT_VERSION_1: u8 = 1;

/// The session permit is a public document signed by a trusted passkey,
/// authorizing a client's session keys to be used to lock data to.
#[derive(Serialize, Deserialize)]
pub struct Permit {
	#[serde(with = "serde_bytes")]
	data: Vec<u8>,
	/// The signature of the permit.
	#[serde(with = "serde_bytes")]
	signature: Vec<u8>,
}

impl Permit {
	/// Create a new session permit from session keys and a signer.
	/// Signs the permit with the passkey and verifies the signature.
	pub async fn create<C: Crypto, K: Clock>(
		crypto: &C,
		clock: &K,
		chain: &Chain,
		signer: &ChainSigner,
		keys: &Keys,
		valid_for_secs: u64,
	) -> Result<Self> {
		// 1. assemble the permit data
		let data = PermitData {
			version: PERMIT_VERSION_1,
			credential_id: signer.id().to_vec(),
			signing_public_key: keys.signing_public_key().to_vec(),
			ecdh_public_key: keys.ecdh_public_key().to_vec(),
			expires_at: clock.now().saturating_add(valid_for_secs),
		};

		// 2. make sure the chain is writable and signer is trusted by the chain
		chain.check_writable()?;

		if !chain.is_trusted_signer(signer) {
			return Err(Error::PasskeyNotTrusted(
				"the signing passkey isn't in the chain's last step",
			));
		}

		// 3. sign the data with the passkey
		let data_bytes = data.to_bytes()?;

		let signature = signer.sign_permit(crypto, &data_bytes).await?;

		let permit = Self {
			data: data_bytes,
			signature,
		};

		// 3.5, verify signature
		permit
			.verify_self(crypto, chain, &chain.head_hash()?)
			.await?;

		// 4. profit
		Ok(permit)
	}

	/// Verify the permit's signature. Returns the permit data if valid.
	/// Fails if the signer isn't trusted.
	pub async fn verify_self<C: Crypto>(
		&self,
		crypto: &C,
		chain: &Chain,
		step_hash: &[u8; 32],
	) -> Result<PermitData> {
		let data = self.data()?;

		if data.version != PERMIT_VERSION_1 {
			return Err(Error::UnsupportedVersion(data.version));
		}

		let Some(passkey) = chain.passkey_in_step(step_hash, &data.credential_id)
		else {
			return Err(Error::InvalidPermit(
				"signing passkey isn't in the named chain step",
			));
		};

		let result = crypto
			.verify(
				passkey.chain_signing_public_key(),
				&permit_signed_bytes(&self.data),
				&self.signature,
			)
			.await?;
		if !result {
			return Err(Error::InvalidPermit("bad signature"));
		}

		Ok(data)
	}

	/// The permit's ID: SHA-256 of its data. Object headers tag each session's
	/// wrapped CEK with it. The signature is left out, since an ECDSA signature
	/// can be changed without the key and would change the ID.
	pub fn hash(&self) -> [u8; 32] {
		Sha256::digest(&self.data).into()
	}

	pub fn data(&self) -> Result<PermitData> {
		PermitData::from_bytes(&self.data)
	}

	/// Whether this permit is for `keys`: both its public keys are theirs.
	pub fn matches(&self, keys: &Keys) -> Result<bool> {
		let data = self.data()?;
		Ok(
			data.signing_public_key == *keys.signing_public_key()
				&& data.ecdh_public_key == *keys.ecdh_public_key(),
		)
	}

	/// To CBOR bytes for storage and transport.
	pub fn to_bytes(&self) -> Result<Vec<u8>> {
		let mut bytes = Vec::new();
		ciborium::ser::into_writer(self, &mut bytes).map_err(|_| {
			Error::Internal("failed to convert permit to bytes".into())
		})?;

		Ok(bytes)
	}

	/// unpack from CBOR bytes for use.
	pub fn from_bytes(data: &[u8]) -> Result<Self> {
		ciborium::de::from_reader(data)
			.map_err(|_| Error::InvalidPermit("can't parse the permit"))
	}
}

#[derive(Serialize, Deserialize)]
pub struct PermitData {
	/// Permit version number
	#[serde(default)]
	version: u8,
	/// The credential ID of the passkey.
	#[serde(with = "serde_bytes")]
	credential_id: Vec<u8>,
	/// The session's public signing key.
	#[serde(with = "serde_bytes")]
	signing_public_key: Vec<u8>,
	/// The session's public ECDH key.
	#[serde(with = "serde_bytes")]
	ecdh_public_key: Vec<u8>,
	/// Expiration time of the permit.
	expires_at: u64,
}

impl PermitData {
	pub fn credential_id(&self) -> &Vec<u8> {
		&self.credential_id
	}

	pub fn signing_public_key(&self) -> &Vec<u8> {
		&self.signing_public_key
	}

	pub fn ecdh_public_key(&self) -> &Vec<u8> {
		&self.ecdh_public_key
	}

	/// Unix time in seconds after which writers stop using the permit.
	pub fn expires_at(&self) -> u64 {
		self.expires_at
	}

	/// To CBOR bytes for storage and transport.
	pub fn to_bytes(&self) -> Result<Vec<u8>> {
		let mut bytes = Vec::new();
		ciborium::ser::into_writer(self, &mut bytes).map_err(|_| {
			Error::Internal("failed to convert permit to bytes".into())
		})?;

		Ok(bytes)
	}

	/// unpack from CBOR bytes for use.
	pub fn from_bytes(data: &[u8]) -> Result<Self> {
		ciborium::de::from_reader(data)
			.map_err(|_| Error::InvalidPermit("can't parse the permit data"))
	}
}
