use crate::{
	deps::crypto::Crypto,
	encryption::unwrap_key,
	session_keys::resources::{Error, Result},
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct Keys {
	#[serde(with = "serde_bytes")]
	signing_public_key: Vec<u8>,

	#[serde(with = "serde_bytes")]
	signing_private_key: Vec<u8>,

	#[serde(with = "serde_bytes")]
	ecdh_public_key: Vec<u8>,

	#[serde(with = "serde_bytes")]
	ecdh_private_key: Vec<u8>,
}

impl Keys {
	/// Generate new session signing and ECDH key pairs.
	pub async fn generate<C: Crypto>(crypto: &C) -> Result<Self> {
		let signing = crypto.sign_generate().await?;
		let ecdh = crypto.ecdh_generate().await?;

		Ok(Self {
			signing_public_key: signing.public,
			signing_private_key: signing.private,
			ecdh_public_key: ecdh.public,
			ecdh_private_key: ecdh.private,
		})
	}

	/// Unwrap an encryption key with this session's ECDH key
	/// and an ephemeral public key.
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

	pub fn signing_public_key(&self) -> &Vec<u8> {
		&self.signing_public_key
	}

	/// The session's private signing key. Secret: kept only for this session.
	pub fn signing_private_key(&self) -> &Vec<u8> {
		&self.signing_private_key
	}

	pub fn ecdh_public_key(&self) -> &Vec<u8> {
		&self.ecdh_public_key
	}

	/// The session's private ECDH key. Secret: kept only for this session.
	pub fn ecdh_private_key(&self) -> &Vec<u8> {
		&self.ecdh_private_key
	}

	/// To CBOR bytes for storage.
	pub fn to_bytes(&self) -> Result<Vec<u8>> {
		let mut bytes = Vec::new();
		ciborium::ser::into_writer(self, &mut bytes)
			.map_err(|_| Error::Internal("failed to convert keys to bytes".into()))?;

		Ok(bytes)
	}

	/// unpack from CBOR bytes for use.
	pub async fn from_bytes<C: Crypto>(crypto: &C, data: &[u8]) -> Result<Self> {
		let keys: Self = ciborium::de::from_reader(data)
			.map_err(|_| Error::InvalidKeys("can't parse the keys"))?;

		keys.validate(crypto).await?;

		Ok(keys)
	}

	/// Ensure that public and private keys match by checking them against each other.
	async fn validate<C: Crypto>(&self, crypto: &C) -> Result<()> {
		let signing_input = self.to_bytes()?;
		let signature = crypto
			.sign(&self.signing_private_key, &signing_input)
			.await
			.map_err(|_| Error::InvalidKeys("signing failed"))?;
		let signing_result = crypto
			.verify(&self.signing_public_key, &signing_input, &signature)
			.await
			.map_err(|_| Error::InvalidKeys("verifying signature failed"))?;
		if !signing_result {
			return Err(Error::InvalidKeys("signing keys mismatch"));
		}

		// make sure private ECDH key matches public ECDH key with a key exchange
		let throwaway_keypair = crypto.ecdh_generate().await?;
		let a = crypto
			.ecdh(&self.ecdh_private_key, &throwaway_keypair.public)
			.await
			.map_err(|_| Error::InvalidKeys("can't use ECDH private key"))?;
		let b = crypto
			.ecdh(&throwaway_keypair.private, &self.ecdh_public_key)
			.await
			.map_err(|_| Error::InvalidKeys("can't use ECDH public key"))?;
		if a != b {
			return Err(Error::InvalidKeys("ECDH key doesn't match"));
		}

		Ok(())
	}
}
