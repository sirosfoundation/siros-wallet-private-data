/// ============================================================================
/// Author notes:
///
/// SESSION PERMIT
/// --------------
///
/// A session permit is a public document signed by a trusted passkey.
/// It is derived from the session keys, containing the session's
/// public signing key and recipient key. 
/// It is uploaded to the server, and used by other clients as
/// a recipient, meaning it can decrypt data locked for it's public
/// recipient key.
///
/// A session permit is created as a CWT (COSE Web Token) and is signed by
/// the passkey that owns the session keys, which makes it easy for other
/// clients to verify it.
/// ============================================================================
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
		keys::{Key, RecipientKey, SigningKey, from_cose_key, to_cose_key},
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
			signing_key: keys.signing_key()?,
			recipient_key: keys.recipient_key()?,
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

		cose::signing::verify_sign1(crypto, &sign1, passkey.chain_signing_key())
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

	/// Whether this permit is for `keys`: both its keys, with their algs, are
	/// theirs.
	pub fn matches(&self, keys: &Keys) -> Result<bool> {
		let data = self.data()?;
		let signing = keys.signing_key()?;
		let recipient = keys.recipient_key()?;
		Ok(
			data.signing_key.public() == signing.public()
				&& data.signing_key.alg() == signing.alg()
				&& data.recipient_key.public() == recipient.public()
				&& data.recipient_key.alg() == recipient.alg(),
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

/// A permit from an unknown version says so; anything else that isn't a
/// permit is just invalid.
fn parse(bytes: &[u8]) -> Result<coset::CoseSign1> {
	cose::signing::parse_sign1(bytes, Typ::PermitV1).map_err(|e| match e {
		CoseError::UnsupportedVersion(version) => {
			Error::UnsupportedVersion(version)
		}
		_ => Error::InvalidPermit("not a permit"),
	})
}

pub struct PermitData {
	/// The credential ID of the passkey.
	credential_id: Vec<u8>,
	/// The session's public signing key.
	signing_key: SigningKey,
	/// The session's public key that objects are encrypted to.
	recipient_key: RecipientKey,
	/// Expiration time of the permit.
	expires_at: u64,
}

impl PermitData {
	pub fn credential_id(&self) -> &Vec<u8> {
		&self.credential_id
	}

	pub fn signing_key(&self) -> &SigningKey {
		&self.signing_key
	}

	pub fn recipient_key(&self) -> &RecipientKey {
		&self.recipient_key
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
		let signing_key = match cnf {
			Some(Value::Map(entries)) => match entries.as_slice() {
				[(label, key)] if *label == Value::from(1) => read_key(key.clone())?,
				_ => return Err(Error::InvalidPermit("cnf must hold one COSE_Key")),
			},
			_ => return Err(Error::InvalidPermit("no cnf")),
		};
		let recipient_key =
			read_key(ecdh.ok_or(Error::InvalidPermit("no ECDH key"))?)?;

		Ok(Self {
			credential_id,
			signing_key,
			recipient_key,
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
				Value::Map(vec![(Value::from(1), cose_key_value(&self.signing_key)?)]),
			)
			.private_claim(ECDH_KEY_CLAIM, cose_key_value(&self.recipient_key)?)
			.build();

		Ok(claims)
	}
}

fn cose_key_value<K: Key>(key: &K) -> Result<Value> {
	to_cose_key(key)?
		.to_cbor_value()
		.map_err(|_| Error::Internal("can't encode a COSE_Key".into()))
}

/// The `COSE_Key`'s `alg` decides which kind of key it is, so a signing key
/// can't be read as a recipient key or the other way round.
fn read_key<K: Key>(value: Value) -> Result<K> {
	let key = CoseKey::from_cbor_value(value)
		.map_err(|_| Error::InvalidPermit("not a COSE_Key"))?;

	from_cose_key(&key).map_err(|_| Error::InvalidPermit("bad key"))
}
