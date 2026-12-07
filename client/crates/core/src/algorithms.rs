use coset::iana;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignAlg {
	Es256,
}

impl SignAlg {
	/// What readers accept. A new algorithm only needs adding here.
	pub(super) const ALLOWED: [SignAlg; 1] = [SignAlg::Es256];

	pub const CURRENT: SignAlg = SignAlg::Es256;

	pub fn to_iana(&self) -> iana::Algorithm {
		match self {
			SignAlg::Es256 => iana::Algorithm::ES256,
		}
	}

	pub fn curve(&self) -> Curve {
		match self {
			SignAlg::Es256 => Curve::P256,
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptAlg {
	A256Gcm,
}

impl EncryptAlg {
	/// What readers accept. A new algorithm only needs adding here.
	pub(super) const ALLOWED: [EncryptAlg; 1] = [EncryptAlg::A256Gcm];

	pub const CURRENT: EncryptAlg = EncryptAlg::A256Gcm;

	pub fn to_iana(&self) -> iana::Algorithm {
		match self {
			EncryptAlg::A256Gcm => iana::Algorithm::A256GCM,
		}
	}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyAgreementAlg {
	EcdhEsA256Kw,
}

impl KeyAgreementAlg {
	pub(super) const ALLOWED: [KeyAgreementAlg; 1] =
		[KeyAgreementAlg::EcdhEsA256Kw];

	pub const CURRENT: KeyAgreementAlg = KeyAgreementAlg::EcdhEsA256Kw;

	pub fn to_iana(&self) -> iana::Algorithm {
		match self {
			KeyAgreementAlg::EcdhEsA256Kw => iana::Algorithm::ECDH_ES_A256KW,
		}
	}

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
