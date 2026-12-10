use coset::iana;
use serde::{Deserialize, Serialize};

pub trait Alg: Copy + 'static {
	const ALLOWED: &'static [Self];
	const CURRENT: Self;
	fn to_cose(&self) -> coset::Algorithm;
}

/// HPKE-1-KE (draft-ietf-cose-hpke). Private use until the draft's id
/// (assumed 47) is registered: coset refuses unregistered ids outside that
/// range.
pub const HPKE_1_KE: i64 = -65647;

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

	pub fn to_iana(&self) -> iana::Algorithm {
		match self {
			SignAlg::Es384 => iana::Algorithm::ES384,
		}
	}
}

impl Alg for SignAlg {
	const ALLOWED: &'static [SignAlg] = &[SignAlg::Es384];

	const CURRENT: SignAlg = SignAlg::Es384;

	fn to_cose(&self) -> coset::Algorithm {
		coset::Algorithm::Assigned(self.to_iana())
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

	pub fn to_iana(&self) -> iana::Algorithm {
		match self {
			EncryptAlg::A256Gcm => iana::Algorithm::A256GCM,
		}
	}
}

impl Alg for EncryptAlg {
	/// What readers accept. A new algorithm only needs adding here.
	const ALLOWED: &'static [EncryptAlg] = &[EncryptAlg::A256Gcm];

	const CURRENT: EncryptAlg = EncryptAlg::A256Gcm;

	fn to_cose(&self) -> coset::Algorithm {
		coset::Algorithm::Assigned(self.to_iana())
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyAgreementAlg {
	Hpke1Ke,
}

impl Alg for KeyAgreementAlg {
	const ALLOWED: &'static [KeyAgreementAlg] = &[KeyAgreementAlg::Hpke1Ke];

	const CURRENT: KeyAgreementAlg = KeyAgreementAlg::Hpke1Ke;

	fn to_cose(&self) -> coset::Algorithm {
		match self {
			KeyAgreementAlg::Hpke1Ke => coset::Algorithm::PrivateUse(HPKE_1_KE),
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

/// Supported HKDF hashes. SHA-384 is our minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HkdfHash {
	Sha384,
}

impl HkdfHash {
	pub fn to_iana(&self) -> iana::Algorithm {
		match self {
			HkdfHash::Sha384 => iana::Algorithm::SHA_384,
		}
	}
}
