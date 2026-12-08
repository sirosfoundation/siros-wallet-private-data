use coset::iana;
use serde::{Deserialize, Serialize};

pub trait Alg: Copy + 'static {
	const ALLOWED: &'static [Self];
	const CURRENT: Self;
	fn to_iana(&self) -> iana::Algorithm;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignAlg {
	Es256,
}

impl SignAlg {
	pub fn curve(&self) -> Curve {
		match self {
			SignAlg::Es256 => Curve::P256,
		}
	}
}

impl Alg for SignAlg {
	const ALLOWED: &'static [SignAlg] = &[SignAlg::Es256];

	const CURRENT: SignAlg = SignAlg::Es256;

	fn to_iana(&self) -> iana::Algorithm {
		match self {
			SignAlg::Es256 => iana::Algorithm::ES256,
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

/// The EC2 curves readers accept. A new curve only needs a variant here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Curve {
	P256,
	P384,
	P521,
}

impl Curve {
	pub const ALLOWED: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];

	pub const CURRENT: Curve = Curve::P384;

	pub fn to_iana(&self) -> iana::EllipticCurve {
		match self {
			Curve::P256 => iana::EllipticCurve::P_256,
			Curve::P384 => iana::EllipticCurve::P_384,
			Curve::P521 => iana::EllipticCurve::P_521,
		}
	}

	/// The size of x and of y.
	pub fn coordinate_size(&self) -> usize {
		match self {
			Curve::P256 => 32,
			Curve::P384 => 48,
			Curve::P521 => 66,
		}
	}
}
