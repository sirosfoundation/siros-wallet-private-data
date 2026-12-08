use coset::{
	Algorithm, AsCborValue, CoseKey, CoseKeyBuilder, KeyType, Label,
	cbor::value::Value, iana,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{
	algorithms::{Alg, Curve, KeyAgreementAlg, SignAlg},
	cose::resources::{CoseError, Result},
	deps::crypto::Crypto,
};

/// A freshly generated key: the public half typed with its alg, and the raw
/// private half.
pub struct KeyPair<P> {
	pub public: P,
	pub private: Vec<u8>,
}

/// Generate a signing key pair for `alg`.
pub async fn generate_signing_key<C: Crypto>(
	crypto: &C,
	alg: SignAlg,
) -> Result<KeyPair<SigningKey>> {
	let raw_key_pair = crypto.sign_generate(alg).await?;

	Ok(KeyPair {
		public: SigningKey::new(
			PublicKey::Ec2(alg.curve(), raw_key_pair.public),
			alg,
		)?,
		private: raw_key_pair.private,
	})
}

/// Generate a recipient key pair for `alg`, on `curve`.
pub async fn generate_recipient_key<C: Crypto>(
	crypto: &C,
	alg: KeyAgreementAlg,
	curve: Curve,
) -> Result<KeyPair<RecipientKey>> {
	let raw = crypto.ecdh_generate(curve).await?;

	Ok(KeyPair {
		public: RecipientKey::new(PublicKey::Ec2(curve, raw.public), alg)?,
		private: raw.private,
	})
}

/// A public signing key, bound to the one alg it's for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKey {
	public: PublicKey,
	alg: SignAlg,
}

impl Key for SigningKey {
	type Alg = SignAlg;

	fn new(public: PublicKey, alg: SignAlg) -> Result<Self> {
		// make sure alg matches key shape and curve
		match public {
			PublicKey::Ec2(c, _) if c == alg.curve() => {}
			_ => return Err(CoseError::Invalid("alg mismatch")),
		}

		Ok(Self { public, alg })
	}

	fn public(&self) -> &PublicKey {
		&self.public
	}

	fn alg(&self) -> SignAlg {
		self.alg
	}
}

impl Serialize for SigningKey {
	fn serialize<S: Serializer>(
		&self,
		s: S,
	) -> std::result::Result<S::Ok, S::Error> {
		serialize_key(self, s)
	}
}

impl<'de> Deserialize<'de> for SigningKey {
	fn deserialize<D: Deserializer<'de>>(
		d: D,
	) -> std::result::Result<Self, D::Error> {
		deserialize_key(d)
	}
}

/// A recipient's public key, that content keys are locked to, bound to the
/// one alg it's for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientKey {
	public: PublicKey,
	alg: KeyAgreementAlg,
}

impl Key for RecipientKey {
	type Alg = KeyAgreementAlg;

	fn new(public: PublicKey, alg: KeyAgreementAlg) -> Result<Self> {
		// make sure alg matches key shape
		match (&public, alg) {
			(PublicKey::Ec2(_, _), KeyAgreementAlg::EcdhEsA256Kw) => {} // _ => return Err(CoseError::Invalid("alg mismatch")),
		}

		Ok(Self { public, alg })
	}

	fn public(&self) -> &PublicKey {
		&self.public
	}

	fn alg(&self) -> KeyAgreementAlg {
		self.alg
	}
}

impl Serialize for RecipientKey {
	fn serialize<S: Serializer>(
		&self,
		s: S,
	) -> std::result::Result<S::Ok, S::Error> {
		serialize_key(self, s)
	}
}

impl<'de> Deserialize<'de> for RecipientKey {
	fn deserialize<D: Deserializer<'de>>(
		d: D,
	) -> std::result::Result<Self, D::Error> {
		deserialize_key(d)
	}
}

/// A public key with the alg it's for. `new` refuses an alg that doesn't fit
/// the key, so a typed key is always a valid pairing.
pub trait Key: Sized {
	type Alg: Alg;

	fn new(public: PublicKey, alg: Self::Alg) -> Result<Self>;
	fn public(&self) -> &PublicKey;
	fn alg(&self) -> Self::Alg;
}

/// One variant per key type, so a non-EC key (e.g. ML-KEM) can be added
/// next to EC2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PublicKey {
	/// Uncompressed SEC1 bytes: `0x04 || x || y`.
	Ec2(Curve, Vec<u8>),
}

impl PublicKey {
	pub fn bytes(&self) -> &[u8] {
		match self {
			PublicKey::Ec2(_, b) => b,
		}
	}
}

pub fn to_cose_key<K: Key>(key: &K) -> Result<CoseKey> {
	match key.public() {
		PublicKey::Ec2(curve, bytes) => {
			let mut cose_key = ec2_to_cose_key(*curve, bytes)?;
			cose_key.alg = Some(Algorithm::Assigned(key.alg().to_iana()));

			Ok(cose_key)
		}
	}
}

/// Keys come from untrusted objects, so anything but the exact shape of a
/// supported public key is refused.
pub fn from_cose_key<K: Key>(key: &CoseKey) -> Result<K> {
	let alg = K::Alg::ALLOWED
		.iter()
		.copied()
		.find(|alg| key.alg == Some(Algorithm::Assigned(alg.to_iana())))
		.ok_or(CoseError::UnsupportedAlgorithm)?;

	let public = match key.kty {
		KeyType::Assigned(iana::KeyType::EC2) => ec2_from_cose_key(key),
		_ => Err(CoseError::UnsupportedKey),
	}?;

	let key = K::new(public, alg)?;

	Ok(key)
}

/// Shape only, no `alg`: for keys whose alg is given elsewhere, like the
/// throwaway key in a recipient entry.
pub fn ec2_to_cose_key(curve: Curve, bytes: &[u8]) -> Result<CoseKey> {
	let size = curve.coordinate_size();
	let Some((&0x04, xy)) = bytes.split_first() else {
		return Err(CoseError::Invalid("not an uncompressed point"));
	};
	if xy.len() != 2 * size {
		return Err(CoseError::Invalid("bad length"));
	}

	let (x, y) = xy.split_at(size);

	Ok(
		CoseKeyBuilder::new_ec2_pub_key(curve.to_iana(), x.to_vec(), y.to_vec())
			.build(),
	)
}

/// Shape only: the `alg`, if any, is the caller's to check.
pub fn ec2_from_cose_key(key: &CoseKey) -> Result<PublicKey> {
	// the throwaway key in a recipient entry is read with this directly,
	// so we make an extra check here.
	if key.kty != KeyType::Assigned(iana::KeyType::EC2) {
		return Err(CoseError::UnsupportedKey);
	}

	if key_param(key, iana::Ec2KeyParameter::D).is_some() {
		return Err(CoseError::Invalid("public key carries a private key"));
	}

	let crv = key_param(key, iana::Ec2KeyParameter::Crv)
		.and_then(|v| v.as_integer())
		.and_then(|i| i64::try_from(i).ok())
		.ok_or(CoseError::Invalid("missing crv"))?;

	let curve = Curve::ALLOWED
		.into_iter()
		.find(|c| c.to_iana() as i64 == crv)
		.ok_or(CoseError::UnsupportedKey)?;

	// y as a bool would be a compressed point, which we never write
	let (Some(Value::Bytes(x)), Some(Value::Bytes(y))) = (
		key_param(key, iana::Ec2KeyParameter::X),
		key_param(key, iana::Ec2KeyParameter::Y),
	) else {
		return Err(CoseError::Invalid("x and y must be byte strings"));
	};

	let size = curve.coordinate_size();
	if x.len() != size || y.len() != size {
		return Err(CoseError::Invalid("bad coordinate length"));
	}

	Ok(PublicKey::Ec2(curve, [&[0x04][..], x, y].concat()))
}

fn key_param(key: &CoseKey, label: iana::Ec2KeyParameter) -> Option<&Value> {
	key
		.params
		.iter()
		.find(|(l, _)| *l == Label::Int(label as i64))
		.map(|(_, v)| v)
}

/// Typed keys are stored as a `COSE_Key` with their `alg`, so whatever holds
/// one (a step's passkey entry, say) writes the standard form.
fn serialize_key<K: Key, S: Serializer>(
	key: &K,
	s: S,
) -> std::result::Result<S::Ok, S::Error> {
	to_cose_key(key)
		.map_err(<S::Error as serde::ser::Error>::custom)?
		.to_cbor_value()
		.map_err(<S::Error as serde::ser::Error>::custom)?
		.serialize(s)
}

/// Goes through `from_cose_key`, so stored keys get the same strict checks as
/// keys in permits.
fn deserialize_key<'de, K: Key, D: Deserializer<'de>>(
	d: D,
) -> std::result::Result<K, D::Error> {
	let value = Value::deserialize(d)?;
	let key = CoseKey::from_cbor_value(value)
		.map_err(<D::Error as serde::de::Error>::custom)?;

	from_cose_key(&key).map_err(<D::Error as serde::de::Error>::custom)
}
