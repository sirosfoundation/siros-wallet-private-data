/// ============================================================================
/// Author notes:
///
/// SESSION KEYS
/// --------------
///
/// Session keys are created at chain load and used to delegate signing and
/// encryption to a short-lived set of keypairs, rather than keeping
/// the passkey's keys in memory or storage.
///
/// They are meant to only live for a day, and are intended to be stored in the
/// client after the passkey's keys have been forgotten.
///
/// This is the private part of the session, the permit is public
/// and uploaded to the backend.
/// ============================================================================
use crate::{
	algorithms::{Alg, Curve, KeyAgreementAlg, SignAlg},
	cose::{
		self,
		keys::{
			Key, PublicKey, RecipientKey, SigningKey, generate_recipient_key,
			generate_signing_key,
		},
	},
	deps::crypto::Crypto,
	session_keys::resources::{Error, Result},
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct Keys {
	sign_alg: SignAlg,

	curve: Curve,

	recipient_alg: KeyAgreementAlg,

	signing_public_key: PublicKey,

	#[serde(with = "serde_bytes")]
	signing_private_key: Vec<u8>,

	recipient_public_key: PublicKey,

	#[serde(with = "serde_bytes")]
	recipient_private_key: Vec<u8>,
}

impl Keys {
	/// Generate new session signing and ECDH key pairs.
	pub async fn generate<C: Crypto>(crypto: &C) -> Result<Self> {
		let alg = SignAlg::CURRENT;
		let curve = Curve::CURRENT;
		let recipient_alg = KeyAgreementAlg::CURRENT;

		let signing = generate_signing_key(crypto, alg).await?;
		let ecdh = generate_recipient_key(crypto, recipient_alg, curve).await?;

		Ok(Self {
			sign_alg: alg,
			curve: curve,
			recipient_alg,
			signing_public_key: signing.public.public().clone(),
			signing_private_key: signing.private,
			recipient_public_key: ecdh.public.public().clone(),
			recipient_private_key: ecdh.private,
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
			&self.recipient_private_key,
			external_aad,
		)
		.await?;

		Ok(result)
	}

	pub fn sign_alg(&self) -> SignAlg {
		self.sign_alg
	}

	/// The session's public signing key, with its alg, as permits carry it.
	pub fn signing_key(&self) -> Result<SigningKey> {
		Ok(SigningKey::new(
			self.signing_public_key.clone(),
			self.sign_alg,
		)?)
	}

	/// The session's public key that objects are encrypted to, with its alg,
	/// as permits carry it.
	pub fn recipient_key(&self) -> Result<RecipientKey> {
		Ok(RecipientKey::new(
			self.recipient_public_key.clone(),
			self.recipient_alg,
		)?)
	}

	/// The session's private signing key. Secret: kept only for this session.
	pub fn signing_private_key(&self) -> &Vec<u8> {
		&self.signing_private_key
	}

	/// The session's private recipient key. Secret: kept only for this session.
	pub fn recipient_private_key(&self) -> &Vec<u8> {
		&self.recipient_private_key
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
		// the stored algs and curve must fit the stored keys, or the keys
		// would only fail later, when used
		self
			.signing_key()
			.map_err(|_| Error::InvalidKeys("sign alg doesn't fit the key"))?;

		self
			.recipient_key()
			.map_err(|_| Error::InvalidKeys("recipient alg doesn't fit the key"))?;

		let PublicKey::Ec2(ecdh_curve, _) = &self.recipient_public_key;
		if *ecdh_curve != self.curve {
			return Err(Error::InvalidKeys(
				"recipient key isn't on the stored curve",
			));
		}

		let signing_input = self.to_bytes()?;
		let signature = crypto
			.sign(self.sign_alg, &self.signing_private_key, &signing_input)
			.await
			.map_err(|_| Error::InvalidKeys("signing failed"))?;
		let signing_result = crypto
			.verify(
				self.sign_alg,
				&self.signing_public_key.bytes(),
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
				&self.recipient_private_key,
				&throwaway_keypair.public,
			)
			.await
			.map_err(|_| Error::InvalidKeys("can't use ECDH private key"))?;
		let b = crypto
			.ecdh(
				self.curve,
				&throwaway_keypair.private,
				&self.recipient_public_key.bytes(),
			)
			.await
			.map_err(|_| Error::InvalidKeys("can't use ECDH public key"))?;
		if a != b {
			return Err(Error::InvalidKeys("ECDH key doesn't match"));
		}

		Ok(())
	}
}
