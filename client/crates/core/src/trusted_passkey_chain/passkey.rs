use serde::{Deserialize, Serialize};

use crate::{
	algorithms::{Curve, EncryptAlg, SignAlg},
	cose::{
		self,
		encryption::decrypt0,
		keys::{PublicKey, generate_ecdh_key, generate_signing_key},
		resources::Typ,
	},
	deps::crypto::Crypto,
	trusted_passkey_chain::{
		PackedStep,
		resources::{Error, Result},
		step::ParsedStep,
		unlocked::Unlocked,
	},
};

pub(crate) const SIGN_STEP_LABEL: &[u8] = b"wallet-step-v1";
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Passkey {
	#[serde(with = "serde_bytes")]
	pub(super) credential_id: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) prf_input: Vec<u8>,

	#[serde(with = "serde_bytes")]
	pub(super) hkdf_input: Vec<u8>,

	pub(super) chain_signing_alg: SignAlg,

	pub(super) chain_signing_public_key: PublicKey,

	#[serde(with = "serde_bytes")]
	pub(super) chain_signing_private_key_encrypted: Vec<u8>,

	pub(super) ecdh_public_key: PublicKey,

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
	) -> Result<(Self, Unlocked)> {
		let chain_signing_alg = SignAlg::CURRENT;
		let chain_signing = generate_signing_key(crypto, chain_signing_alg).await?;

		let ecdh = generate_ecdh_key(crypto, Curve::CURRENT).await?;

		// fresh salt for HKDF, stored so we can derive the same key later
		let hkdf_input = crypto.random(32).await?;
		let wrapping_key = crypto.hkdf(prf_output, &hkdf_input, HKDF_INFO).await?;

		let chain_signing_aad = derive_aad(&credential_id, b"chain-sign");
		let chain_signing_private_key_encrypted = cose::encryption::encrypt0(
			crypto,
			EncryptAlg::CURRENT,
			Typ::PrivateKeyV1,
			&wrapping_key,
			&chain_signing.private,
			&chain_signing_aad,
		)
		.await?;

		let ecdh_aad = derive_aad(&credential_id, b"ecdh");
		let ecdh_private_key_encrypted = cose::encryption::encrypt0(
			crypto,
			EncryptAlg::CURRENT,
			Typ::PrivateKeyV1,
			&wrapping_key,
			&ecdh.private,
			&ecdh_aad,
		)
		.await?;

		let passkey = Self {
			credential_id: credential_id.clone(),
			prf_input,
			hkdf_input,
			chain_signing_alg,
			chain_signing_public_key: chain_signing.public,
			chain_signing_private_key_encrypted,
			ecdh_public_key: ecdh.public,
			ecdh_private_key_encrypted,
		};

		let signer = ChainSigner::new(
			credential_id.clone(),
			chain_signing_alg,
			chain_signing.private,
		);

		let ecdh_private_key = ecdh.private;

		let unlocked = Unlocked::new(signer, ecdh_private_key);

		Ok((passkey, unlocked))
	}

	/// Unlock the passkey to get signing and ECDH keys.
	pub async fn unlock<C: Crypto>(
		&self,
		crypto: &C,
		prf_output: &[u8],
	) -> Result<Unlocked> {
		let wrapping_key =
			crypto.hkdf(prf_output, &self.hkdf_input, HKDF_INFO).await?;

		// decrypt chain signing key
		let chain_signing_aad = derive_aad(&self.credential_id, b"chain-sign");
		let private_chain_signing_key = decrypt0(
			crypto,
			&self.chain_signing_private_key_encrypted,
			Typ::PrivateKeyV1,
			&wrapping_key,
			&chain_signing_aad,
		)
		.await
		.map_err(|_| Error::UnlockFailed("can't decrypt the chain signing key"))?;

		// make sure private chain signing key matches public signing key
		let chain_input = derive_aad(&self.credential_id, b"chain-sign-test");
		let chain_signature = crypto
			.sign(
				self.chain_signing_alg,
				&private_chain_signing_key,
				&chain_input,
			)
			.await?;
		let chain_sign_result = crypto
			.verify(
				self.chain_signing_alg,
				&self.chain_signing_public_key.bytes(),
				&chain_input,
				&chain_signature,
			)
			.await?;
		if !chain_sign_result {
			return Err(Error::UnlockFailed("chain signing key doesn't match"));
		}

		// decrypt ECDH key
		let ecdh_aad = derive_aad(&self.credential_id, b"ecdh");
		let private_ecdh_key = decrypt0(
			crypto,
			&self.ecdh_private_key_encrypted,
			Typ::PrivateKeyV1,
			&wrapping_key,
			&ecdh_aad,
		)
		.await
		.map_err(|_| Error::UnlockFailed("can't decrypt the ECDH key"))?;

		// make sure private ECDH key matches public ECDH key with a key exchange
		let PublicKey::Ec2(curve, _) = &self.ecdh_public_key;

		let throwaway_keypair = crypto.ecdh_generate(*curve).await?;
		let a = crypto
			.ecdh(*curve, &private_ecdh_key, &throwaway_keypair.public)
			.await?;
		let b = crypto
			.ecdh(
				*curve,
				&throwaway_keypair.private,
				&self.ecdh_public_key.bytes(),
			)
			.await?;
		if a != b {
			return Err(Error::UnlockFailed("ECDH key doesn't match"));
		}

		let signer = ChainSigner::new(
			self.credential_id.clone(),
			self.chain_signing_alg,
			private_chain_signing_key,
		);

		Ok(Unlocked::new(signer, private_ecdh_key))
	}

	pub fn credential_id(&self) -> &Vec<u8> {
		&self.credential_id
	}

	pub fn prf_input(&self) -> &Vec<u8> {
		&self.prf_input
	}

	pub fn chain_signing_public_key(&self) -> &PublicKey {
		&self.chain_signing_public_key
	}

	pub fn ecdh_public_key(&self) -> &PublicKey {
		&self.ecdh_public_key
	}
}

/// Read before any check, to know what to prompt the passkey with.
/// A wrong PRF input from a bad backend only makes the unlock fail.
pub fn unverified_passkeys(steps: &[PackedStep]) -> Vec<UnverifiedPasskey> {
	let mut found: Vec<UnverifiedPasskey> = Vec::new();

	for step in steps.iter().rev() {
		let Ok(parsed) = ParsedStep::parse(step.clone()) else {
			continue;
		};

		for p in &parsed.body.passkeys {
			if !found.iter().any(|f| f.credential_id == p.credential_id) {
				found.push(UnverifiedPasskey {
					credential_id: p.credential_id.to_vec(),
					prf_input: p.prf_input.to_vec(),
				});
			}
		}
	}

	found
}

#[derive(Clone)]
pub struct UnverifiedPasskey {
	pub credential_id: Vec<u8>,
	pub prf_input: Vec<u8>,
}

#[derive(Clone)]
pub struct ChainSigner {
	pub(super) id: Vec<u8>,
	pub(super) key: Vec<u8>,
	pub(super) alg: SignAlg,
}

impl ChainSigner {
	pub fn new(id: Vec<u8>, alg: SignAlg, key: Vec<u8>) -> Self {
		Self { id, alg, key }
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
		claims: Vec<u8>,
	) -> Result<Vec<u8>> {
		let result = cose::signing::create_sign1(
			crypto,
			self.alg,
			Typ::PermitV1,
			vec![],
			claims,
			&self.key,
		)
		.await?;

		Ok(result)
	}

	async fn sign<C: Crypto>(&self, crypto: &C, data: &[u8]) -> Result<Vec<u8>> {
		Ok(crypto.sign(self.alg, &self.key, data).await?)
	}
}

/// The bytes a step signature covers: the step label, then the body.
pub(crate) fn step_signed_bytes(body: &[u8]) -> Vec<u8> {
	[SIGN_STEP_LABEL, body].concat()
}

fn derive_aad(cred: &Vec<u8>, tag: &[u8]) -> Vec<u8> {
	[cred.as_slice(), tag].concat()
}
