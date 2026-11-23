use serde::{Deserialize, Serialize};

use crate::{
	deps::crypto::Crypto,
	trusted_passkey_chain::resources::{Error, Result},
};

pub(super) const SIGN_DATA_LABEL: &[u8] = b"wallet-data-v1";
pub(crate) const SIGN_STEP_LABEL: &[u8] = b"wallet-step-v1";
pub(crate) const SIGN_PERMIT_LABEL: &[u8] = b"wallet-session-permit-v1";
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Passkey {
	#[serde(with = "serde_bytes")]
	pub(super) credential_id: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) prf_input: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) hkdf_input: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) chain_signing_public_key: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) chain_signing_private_key_encrypted: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) data_signing_public_key: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) data_signing_private_key_encrypted: Vec<u8>,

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
	) -> Result<(Self, PasskeySigners, Vec<u8>)> {
		let chain_signing = crypto.sign_generate().await?;
		let data_signing = crypto.sign_generate().await?;
		let ecdh = crypto.ecdh_generate().await?;

		// fresh salt for HKDF, stored so we can derive the same key later
		let hkdf_input = crypto.random(32).await?;
		let wrapping_key = crypto.hkdf(prf_output, &hkdf_input, HKDF_INFO).await?;

		let chain_signing_aad = derive_aad(&credential_id, b"chain-sign");
		let chain_signing_private_key_encrypted = crypto
			.encrypt(&wrapping_key, &chain_signing.private, &chain_signing_aad)
			.await?;

		let data_signing_aad = derive_aad(&credential_id, b"data-sign");
		let data_signing_private_key_encrypted = crypto
			.encrypt(&wrapping_key, &data_signing.private, &data_signing_aad)
			.await?;

		let ecdh_aad = derive_aad(&credential_id, b"ecdh");
		let ecdh_private_key_encrypted = crypto
			.encrypt(&wrapping_key, &ecdh.private, &ecdh_aad)
			.await?;

		let passkey = Self {
			credential_id: credential_id.clone(),
			prf_input,
			hkdf_input,
			chain_signing_public_key: chain_signing.public,
			chain_signing_private_key_encrypted,
			data_signing_public_key: data_signing.public,
			data_signing_private_key_encrypted,
			ecdh_public_key: ecdh.public,
			ecdh_private_key_encrypted,
		};

		let signers = PasskeySigners::new(
			ChainSigner::new(credential_id.clone(), chain_signing.private),
			DataSigner::new(credential_id.clone(), data_signing.private),
		);

		let ecdh_private_key = ecdh.private;

		Ok((passkey, signers, ecdh_private_key))
	}

	/// Unlock the passkey to get signing and ECDH keys.
	pub async fn unlock<C: Crypto>(
		&self,
		crypto: &C,
		prf_output: &[u8],
	) -> Result<(PasskeySigners, Vec<u8>)> {
		let wrapping_key =
			crypto.hkdf(prf_output, &self.hkdf_input, HKDF_INFO).await?;

		// decrypt chain signing key
		let chain_signing_aad = derive_aad(&self.credential_id, b"chain-sign");
		let private_chain_signing_key = crypto
			.decrypt(
				&wrapping_key,
				&self.chain_signing_private_key_encrypted,
				&chain_signing_aad,
			)
			.await
			.map_err(|_| {
				Error::UnlockFailed("can't decrypt the chain signing key")
			})?;

		// make sure private chain signing key matches public signing key
		let chain_input = derive_aad(&self.credential_id, b"chain-sign-test");
		let chain_signature = crypto
			.sign(&private_chain_signing_key, &chain_input)
			.await?;
		let chain_sign_result = crypto
			.verify(
				&self.chain_signing_public_key,
				&chain_input,
				&chain_signature,
			)
			.await?;
		if !chain_sign_result {
			return Err(Error::UnlockFailed("chain signing key doesn't match"));
		}

		// decrypt data signing key
		let data_signing_aad = derive_aad(&self.credential_id, b"data-sign");
		let private_data_signing_key = crypto
			.decrypt(
				&wrapping_key,
				&self.data_signing_private_key_encrypted,
				&data_signing_aad,
			)
			.await
			.map_err(|_| Error::UnlockFailed("can't decrypt the data signing key"))?;

		// make sure private data signing key matches public signing key
		let data_input = derive_aad(&self.credential_id, b"data-sign-test");
		let data_signature =
			crypto.sign(&private_data_signing_key, &data_input).await?;
		let data_sign_result = crypto
			.verify(&self.data_signing_public_key, &data_input, &data_signature)
			.await?;
		if !data_sign_result {
			return Err(Error::UnlockFailed("data signing key doesn't match"));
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

		let signers = PasskeySigners::new(
			ChainSigner::new(self.credential_id.clone(), private_chain_signing_key),
			DataSigner::new(self.credential_id.clone(), private_data_signing_key),
		);

		Ok((signers, private_ecdh_key))
	}

	pub fn credential_id(&self) -> &Vec<u8> {
		&self.credential_id
	}

	pub fn chain_signing_public_key(&self) -> &Vec<u8> {
		&self.chain_signing_public_key
	}

	pub fn data_signing_public_key(&self) -> &Vec<u8> {
		&self.data_signing_public_key
	}

	pub fn ecdh_public_key(&self) -> &Vec<u8> {
		&self.ecdh_public_key
	}
}

#[derive(Clone)]
pub struct PasskeySigners {
	chain: ChainSigner,
	data: DataSigner,
}

impl PasskeySigners {
	pub fn new(chain: ChainSigner, data: DataSigner) -> Self {
		Self { chain, data }
	}

	pub fn chain(&self) -> &ChainSigner {
		&self.chain
	}
	pub fn data(&self) -> &DataSigner {
		&self.data
	}
}

#[derive(Clone)]
pub struct ChainSigner {
	pub(super) id: Vec<u8>,
	pub(super) key: Vec<u8>,
}

impl ChainSigner {
	pub fn new(id: Vec<u8>, key: Vec<u8>) -> Self {
		Self { id, key }
	}

	pub fn id(&self) -> &Vec<u8> {
		&self.id
	}

	pub async fn sign_step<C: Crypto>(
		&self,
		crypto: &C,
		data: &[u8],
	) -> Result<Vec<u8>> {
		self.sign(crypto, &step_signed_bytes(data)).await
	}

	pub async fn sign_permit<C: Crypto>(
		&self,
		crypto: &C,
		data: &[u8],
	) -> Result<Vec<u8>> {
		self.sign(crypto, &permit_signed_bytes(data)).await
	}

	async fn sign<C: Crypto>(&self, crypto: &C, data: &[u8]) -> Result<Vec<u8>> {
		Ok(crypto.sign(&self.key, data).await?)
	}
}

/// The bytes a step signature covers: the step label, then the body.
pub(crate) fn step_signed_bytes(body: &[u8]) -> Vec<u8> {
	[SIGN_STEP_LABEL, body].concat()
}

/// The bytes a session permit signature covers: the permit label, then the
/// permit data.
pub(crate) fn permit_signed_bytes(data: &[u8]) -> Vec<u8> {
	[SIGN_PERMIT_LABEL, data].concat()
}

#[derive(Clone)]
pub struct DataSigner {
	pub(super) id: Vec<u8>,
	pub(super) key: Vec<u8>,
}

impl DataSigner {
	pub fn new(id: Vec<u8>, key: Vec<u8>) -> Self {
		Self { id, key }
	}

	pub fn id(&self) -> &Vec<u8> {
		&self.id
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
