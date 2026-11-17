use serde::{Deserialize, Serialize};

use crate::{
	deps::crypto::Crypto,
	trusted_passkey_chain::resources::{Error, Result},
};

pub(super) const SIGN_DATA_LABEL: &[u8] = b"wallet-data-v1";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Passkey {
	#[serde(with = "serde_bytes")]
	pub(super) credential_id: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) prf_input: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) hkdf_input: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) signing_public_key: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) signing_private_key_encrypted: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) ecdh_public_key: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) ecdh_private_key_encrypted: Vec<u8>,
}

pub(super) const HKDF_INFO: &[u8] = b"wallet-passkey-v1";

impl Passkey {
	/// Create a new passkey with keys and encrypted private keys.
	pub async fn new<C: Crypto>(
		crypto: &C,
		credential_id: Vec<u8>,
		prf_input: Vec<u8>,
		prf_output: &[u8],
	) -> Result<(Self, Signer, Vec<u8>)> {
		let signing = crypto.sign_generate().await?;
		let ecdh = crypto.ecdh_generate().await?;

		// fresh salt for HKDF, stored so we can derive the same key later
		let hkdf_input = crypto.random(32).await?;
		let wrapping_key = crypto.hkdf(prf_output, &hkdf_input, HKDF_INFO).await?;

		let signing_aad = derive_aad(&credential_id, b"sign");
		let signing_private_key_encrypted = crypto
			.encrypt(&wrapping_key, &signing.private, &signing_aad)
			.await?;

		let ecdh_aad = derive_aad(&credential_id, b"ecdh");
		let ecdh_private_key_encrypted = crypto
			.encrypt(&wrapping_key, &ecdh.private, &ecdh_aad)
			.await?;

		let passkey = Self {
			credential_id: credential_id.clone(),
			prf_input,
			hkdf_input,
			signing_public_key: signing.public,
			signing_private_key_encrypted,
			ecdh_public_key: ecdh.public,
			ecdh_private_key_encrypted,
		};

		let signer = Signer::new(credential_id, signing.private);

		let ecdh_private_key = ecdh.private;

		Ok((passkey, signer, ecdh_private_key))
	}

	/// Unlock the passkey to get signing and ECDH keys.
	pub async fn unlock<C: Crypto>(
		&self,
		crypto: &C,
		prf_output: &[u8],
	) -> Result<(Signer, Vec<u8>)> {
		let wrapping_key =
			crypto.hkdf(prf_output, &self.hkdf_input, HKDF_INFO).await?;

		// decrypt signing key
		let signing_aad = derive_aad(&self.credential_id, b"sign");
		let private_signing_key = crypto
			.decrypt(
				&wrapping_key,
				&self.signing_private_key_encrypted,
				&signing_aad,
			)
			.await
			.map_err(|_| Error::UnlockFailed("can't decrypt the signing key"))?;

		// make sure private signing key matches public signing key
		let input = derive_aad(&self.credential_id, b"sign-test");
		let signature = crypto.sign(&private_signing_key, &input).await?;
		let sign_result = crypto
			.verify(&self.signing_public_key, &input, &signature)
			.await?;
		if !sign_result {
			return Err(Error::UnlockFailed("signing key doesn't match"));
		}

		// decrypt ECDH key
		let ecdh_aad = derive_aad(&self.credential_id, b"ecdh");
		let private_ecdh_key = crypto
			.decrypt(&wrapping_key, &self.ecdh_private_key_encrypted, &ecdh_aad)
			.await
			.map_err(|_| Error::UnlockFailed("can't decrypt the ECDH key"))?;

		// make sure private ECDH key matches public ECDH key with a key exchange
		let throwaway_keypair = crypto.ecdh_generate().await?;
		let a = crypto
			.ecdh(&private_ecdh_key, &throwaway_keypair.public)
			.await?;
		let b = crypto
			.ecdh(&throwaway_keypair.private, &self.ecdh_public_key)
			.await?;
		if a != b {
			return Err(Error::UnlockFailed("ECDH key doesn't match"));
		}

		Ok((
			Signer::new(self.credential_id.clone(), private_signing_key),
			private_ecdh_key,
		))
	}

	pub fn credential_id(&self) -> &Vec<u8> {
		&self.credential_id
	}

	pub fn signing_public_key(&self) -> &Vec<u8> {
		&self.signing_public_key
	}

	pub fn ecdh_public_key(&self) -> &Vec<u8> {
		&self.ecdh_public_key
	}
}

#[derive(Clone)]
pub struct Signer {
	pub(super) id: Vec<u8>,
	pub(super) key: Vec<u8>,
}

impl Signer {
	pub fn new(id: Vec<u8>, key: Vec<u8>) -> Self {
		Self { id, key }
	}

	pub fn key(&self) -> &[u8] {
		&self.key
	}

	pub(super) async fn sign<C: Crypto>(
		&self,
		crypto: &C,
		data: &[u8],
	) -> Result<Vec<u8>> {
		let data = [SIGN_DATA_LABEL, data].concat();
		Ok(crypto.sign(&self.key, &data).await?)
	}
}

fn derive_aad(cred: &Vec<u8>, tag: &[u8]) -> Vec<u8> {
	[cred.as_slice(), tag].concat()
}
