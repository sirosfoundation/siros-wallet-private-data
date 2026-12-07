use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use coset::{
	AsCborValue, CborSerializable, CoseKey,
	cbor::value::Value,
	cwt::{ClaimName, ClaimsSet, ClaimsSetBuilder, Timestamp},
	iana,
};

use crate::{
	cose::{
		self,
		keys::{PublicKey, from_cose_key, to_cose_key},
		resources::{CoseError, Typ},
	},
	deps::{clock::Clock, crypto::Crypto},
	hash::Hash,
	session_keys::{
		keys::Keys,
		resources::{Error, Result},
	},
	trusted_passkey_chain::{Chain, ChainSigner},
};

/// Private-use claim holding the session's ECDH key. `cnf` only holds one
/// key, so it gets the signing key.
const ECDH_KEY_CLAIM: i64 = -65537;

/// The session permit is a public document signed by a trusted passkey,
/// authorizing a client's session keys to be used to lock data to. A CWT in
/// a `COSE_Sign1`.
pub struct Permit {
	bytes: Vec<u8>,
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
			credential_id: signer.id().to_vec(),
			signing_public_key: keys.signing_public_key(),
			ecdh_public_key: keys.ecdh_public_key(),
			expires_at: clock.now().saturating_add(valid_for_secs),
		};

		// 2. make sure the chain is writable and signer is trusted by the chain
		chain.check_writable()?;

		if !chain.is_trusted_signer(signer) {
			return Err(Error::PasskeyNotTrusted(
				"the signing passkey isn't in the chain's last step",
			));
		}

		// 3. sign the claims with the passkey
		let payload = data
			.to_claims()?
			.to_vec()
			.map_err(|_| Error::Internal("can't encode the permit claims".into()))?;

		let permit = Self {
			bytes: signer.sign_permit(crypto, payload).await?,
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
		step_hash: &Hash,
	) -> Result<PermitData> {
		let sign1 = parse(&self.bytes)?;
		let data = PermitData::from_sign1(&sign1)?;

		let Some(passkey) = chain.passkey_in_step(step_hash, &data.credential_id)
		else {
			return Err(Error::InvalidPermit(
				"signing passkey isn't in the named chain step",
			));
		};

		cose::signing::verify_sign1(
			crypto,
			&sign1,
			passkey.chain_signing_public_key(),
		)
		.await
		.map_err(|e| match e {
			CoseError::BadSignature => Error::InvalidPermit("bad signature"),
			other => other.into(),
		})?;

		Ok(data)
	}

	/// The permit's ID: hash of what the passkey signed, the protected header
	/// and the claims. Object headers tag each session's wrapped CEK with it.
	/// The signature is left out, since an ECDSA signature can be changed
	/// without the key and would change the ID.
	pub fn hash(&self) -> Result<Hash> {
		let sign1 = parse(&self.bytes)?;

		Ok(Hash::new(&sign1.tbs_data(&[])))
	}

	/// What the permit says. Doesn't check the signature: use `verify_self`.
	pub fn data(&self) -> Result<PermitData> {
		PermitData::from_sign1(&parse(&self.bytes)?)
	}

	/// Whether this permit is for `keys`: both its public keys are theirs.
	pub fn matches(&self, keys: &Keys) -> Result<bool> {
		let data = self.data()?;
		Ok(
			data.signing_public_key == keys.signing_public_key()
				&& data.ecdh_public_key == keys.ecdh_public_key(),
		)
	}

	/// To CBOR bytes for storage and transport.
	pub fn to_bytes(&self) -> Vec<u8> {
		self.bytes.clone()
	}

	/// unpack from CBOR bytes for use.
	pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
		parse(bytes)?;

		Ok(Self {
			bytes: bytes.to_vec(),
		})
	}
}

fn parse(bytes: &[u8]) -> Result<coset::CoseSign1> {
	cose::signing::parse_sign1(bytes, Typ::PermitV1)
		.map_err(|_| Error::InvalidPermit("not a permit"))
}

pub struct PermitData {
	/// The credential ID of the passkey.
	credential_id: Vec<u8>,
	/// The session's public signing key.
	signing_public_key: PublicKey,
	/// The session's public ECDH key.
	ecdh_public_key: PublicKey,
	/// Expiration time of the permit.
	expires_at: u64,
}

impl PermitData {
	pub fn credential_id(&self) -> &Vec<u8> {
		&self.credential_id
	}

	pub fn signing_public_key(&self) -> &PublicKey {
		&self.signing_public_key
	}

	pub fn ecdh_public_key(&self) -> &PublicKey {
		&self.ecdh_public_key
	}

	/// Unix time in seconds after which writers stop using the permit.
	pub fn expires_at(&self) -> u64 {
		self.expires_at
	}

	fn from_sign1(sign1: &coset::CoseSign1) -> Result<Self> {
		let payload = sign1
			.payload
			.as_ref()
			.ok_or(Error::InvalidPermit("no claims"))?;
		let claims = ClaimsSet::from_slice(payload)
			.map_err(|_| Error::InvalidPermit("can't parse the claims"))?;

		Self::from_claims(claims)
	}

	/// Claims come from untrusted permits, so anything but exactly `iss`,
	/// `exp`, `cnf` and the ECDH key claim is refused.
	fn from_claims(claims: ClaimsSet) -> Result<Self> {
		let ClaimsSet {
			issuer,
			subject: None,
			audience: None,
			expiration_time,
			not_before: None,
			issued_at: None,
			cwt_id: None,
			rest,
		} = claims
		else {
			return Err(Error::InvalidPermit("unexpected claims"));
		};

		let credential_id = URL_SAFE_NO_PAD
			.decode(issuer.ok_or(Error::InvalidPermit("no iss"))?)
			.map_err(|_| Error::InvalidPermit("iss isn't base64url"))?;

		let expires_at = match expiration_time {
			Some(Timestamp::WholeSeconds(n)) => {
				u64::try_from(n).map_err(|_| Error::InvalidPermit("exp is negative"))?
			}
			_ => return Err(Error::InvalidPermit("exp must be whole seconds")),
		};

		let mut cnf = None;
		let mut ecdh = None;
		for (name, value) in rest {
			let slot = match name {
				ClaimName::Assigned(iana::CwtClaimName::Cnf) => &mut cnf,
				ClaimName::PrivateUse(ECDH_KEY_CLAIM) => &mut ecdh,
				_ => return Err(Error::InvalidPermit("unexpected claims")),
			};
			if slot.replace(value).is_some() {
				return Err(Error::InvalidPermit("duplicate claim"));
			}
		}

		// RFC 8747: cnf is a map, with the key under 1 (COSE_Key)
		let signing_public_key = match cnf {
			Some(Value::Map(entries)) => match entries.as_slice() {
				[(label, key)] if *label == Value::from(1) => public_key(key.clone())?,
				_ => return Err(Error::InvalidPermit("cnf must hold one COSE_Key")),
			},
			_ => return Err(Error::InvalidPermit("no cnf")),
		};
		let ecdh_public_key =
			public_key(ecdh.ok_or(Error::InvalidPermit("no ECDH key"))?)?;

		Ok(Self {
			credential_id,
			signing_public_key,
			ecdh_public_key,
			expires_at,
		})
	}

	fn to_claims(&self) -> Result<ClaimsSet> {
		let expires_at = i64::try_from(self.expires_at)
			.map_err(|_| Error::InvalidInput("expiry too far in the future"))?;

		let claims = ClaimsSetBuilder::new()
			.issuer(URL_SAFE_NO_PAD.encode(&self.credential_id))
			.expiration_time(Timestamp::WholeSeconds(expires_at))
			.claim(
				iana::CwtClaimName::Cnf,
				Value::Map(vec![(
					Value::from(1),
					cose_key_value(&self.signing_public_key)?,
				)]),
			)
			.private_claim(ECDH_KEY_CLAIM, cose_key_value(&self.ecdh_public_key)?)
			.build();

		Ok(claims)
	}
}

fn cose_key_value(key: &PublicKey) -> Result<Value> {
	to_cose_key(key)?
		.to_cbor_value()
		.map_err(|_| Error::Internal("can't encode a COSE_Key".into()))
}

fn public_key(value: Value) -> Result<PublicKey> {
	let key = CoseKey::from_cbor_value(value)
		.map_err(|_| Error::InvalidPermit("not a COSE_Key"))?;

	from_cose_key(&key).map_err(|_| Error::InvalidPermit("bad key"))
}
