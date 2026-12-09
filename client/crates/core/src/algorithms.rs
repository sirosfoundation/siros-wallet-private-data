use coset::iana;
use serde::{Deserialize, Serialize};

pub trait Alg: Copy + 'static {
	const ALLOWED: &'static [Self];
	const CURRENT: Self;
	fn to_iana(&self) -> iana::Algorithm;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignAlg {
	Es384,
}

impl SignAlg {
	pub fn curve(&self) -> Curve {
		match self {
			SignAlg::Es384 => Curve::P384,
		}
	}
}

impl Alg for SignAlg {
	const ALLOWED: &'static [SignAlg] = &[SignAlg::Es384];

	const CURRENT: SignAlg = SignAlg::Es384;

	fn to_iana(&self) -> iana::Algorithm {
		match self {
			SignAlg::Es384 => iana::Algorithm::ES384,
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptAlg {
	A256Gcm,
}

impl EncryptAlg {
	pub fn key_len(&self) -> usize {
		match self {
			EncryptAlg::A256Gcm => 32,
		}
	}

	pub fn nonce_len(&self) -> usize {
		match self {
			EncryptAlg::A256Gcm => 12,
		}
	}
}

impl Alg for EncryptAlg {
	/// What readers accept. A new algorithm only needs adding here.
	const ALLOWED: &'static [EncryptAlg] = &[EncryptAlg::A256Gcm];

	const CURRENT: EncryptAlg = EncryptAlg::A256Gcm;

	fn to_iana(&self) -> iana::Algorithm {
		match self {
			EncryptAlg::A256Gcm => iana::Algorithm::A256GCM,
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyAgreementAlg {
	EcdhEsA256Kw,
}

impl KeyAgreementAlg {
	pub fn wrap_alg(&self) -> iana::Algorithm {
		match self {
			KeyAgreementAlg::EcdhEsA256Kw => iana::Algorithm::A256KW,
		}
	}

	pub fn kek_len(&self) -> usize {
		match self {
			KeyAgreementAlg::EcdhEsA256Kw => 32,
		}
	}
}

impl Alg for KeyAgreementAlg {
	const ALLOWED: &'static [KeyAgreementAlg] = &[KeyAgreementAlg::EcdhEsA256Kw];

	const CURRENT: KeyAgreementAlg = KeyAgreementAlg::EcdhEsA256Kw;

	fn to_iana(&self) -> iana::Algorithm {
		match self {
			KeyAgreementAlg::EcdhEsA256Kw => iana::Algorithm::ECDH_ES_A256KW,
		}
	}
}

/// The EC2 curves we know. Readers accept only ALLOWED
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Curve {
	P384,
	P521,
}

impl Curve {
	pub const ALLOWED: [Curve; 1] = [Curve::P384];

	pub const CURRENT: Curve = Curve::P384;

	pub fn to_iana(&self) -> iana::EllipticCurve {
		match self {
			Curve::P384 => iana::EllipticCurve::P_384,
			Curve::P521 => iana::EllipticCurve::P_521,
		}
	}

	/// The size of x and of y.
	pub fn coordinate_size(&self) -> usize {
		match self {
			Curve::P384 => 48,
			Curve::P521 => 66,
		}
	}
}

/// Supported HKDF hashes.
/// Sha256 is still here because EcdhEsA256Kw uses it, once we upgrade
/// that it should be removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HkdfHash {
	Sha256,
	Sha384,
}

impl HkdfHash {
	pub fn to_iana(&self) -> iana::Algorithm {
		match self {
			HkdfHash::Sha256 => iana::Algorithm::SHA_256,
			HkdfHash::Sha384 => iana::Algorithm::SHA_384,
		}
	}
}
