use crate::{
	algorithms::{Curve, SignAlg},
	cose::{self, keys::PublicKey},
	deps::crypto::Crypto,
	session_keys::resources::{Error, Result},
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct Keys {
	sign_alg: SignAlg,

	curve: Curve,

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
		let alg = SignAlg::CURRENT;
		let curve = Curve::CURRENT;

		let signing = crypto.sign_generate(alg).await?;
		let ecdh = crypto.ecdh_generate(curve).await?;

		Ok(Self {
			sign_alg: alg,
			curve: curve,
			signing_public_key: signing.public,
			signing_private_key: signing.private,
			ecdh_public_key: ecdh.public,
			ecdh_private_key: ecdh.private,
		})
	}

	pub async fn decrypt<C: Crypto>(
		&self,
		crypto: &C,
		bytes: &[u8],
		kid: &[u8],
		external_aad: &[u8],
	) -> Result<Vec<u8>> {
		let result = cose::encryption::decrypt(
			crypto,
			bytes,
			cose::resources::Typ::EncryptedV1,
			kid,
			&self.ecdh_private_key,
			external_aad,
		)
		.await?;

		Ok(result)
	}

	pub fn sign_alg(&self) -> SignAlg {
		self.sign_alg
	}

	pub fn signing_public_key(&self) -> PublicKey {
		PublicKey::Ec2(self.sign_alg.curve(), self.signing_public_key.clone())
	}

	/// The session's private signing key. Secret: kept only for this session.
	pub fn signing_private_key(&self) -> &Vec<u8> {
		&self.signing_private_key
	}

	pub fn ecdh_public_key(&self) -> PublicKey {
		PublicKey::Ec2(self.curve, self.ecdh_public_key.clone())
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
			.sign(self.sign_alg, &self.signing_private_key, &signing_input)
			.await
			.map_err(|_| Error::InvalidKeys("signing failed"))?;
		let signing_result = crypto
			.verify(
				self.sign_alg,
				&self.signing_public_key,
				&signing_input,
				&signature,
			)
			.await
			.map_err(|_| Error::InvalidKeys("verifying signature failed"))?;
		if !signing_result {
			return Err(Error::InvalidKeys("signing keys mismatch"));
		}

		// make sure private ECDH key matches public ECDH key with a key exchange
		let throwaway_keypair = crypto.ecdh_generate(self.curve).await?;
		let a = crypto
			.ecdh(
				self.curve,
				&self.ecdh_private_key,
				&throwaway_keypair.public,
			)
			.await
			.map_err(|_| Error::InvalidKeys("can't use ECDH private key"))?;
		let b = crypto
			.ecdh(
				self.curve,
				&throwaway_keypair.private,
				&self.ecdh_public_key,
			)
			.await
			.map_err(|_| Error::InvalidKeys("can't use ECDH public key"))?;
		if a != b {
			return Err(Error::InvalidKeys("ECDH key doesn't match"));
		}

		Ok(())
	}
}
