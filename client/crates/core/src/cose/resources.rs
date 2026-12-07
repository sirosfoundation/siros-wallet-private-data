use coset::iana;

use crate::deps::crypto::CryptoError;

/// RFC 9596.
pub(super) const TYP: i64 = 16;
/// COSE Hash Envelope.
pub const PAYLOAD_HASH_ALG: i64 = 258;

pub(super) type Result<T> = std::result::Result<T, CoseError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignAlg {
	Es256,
}

impl SignAlg {
	/// What readers accept. A new algorithm only needs adding here.
	pub(super) const ALLOWED: [SignAlg; 1] = [SignAlg::Es256];

	pub fn to_iana(&self) -> iana::Algorithm {
		match self {
			SignAlg::Es256 => iana::Algorithm::ES256,
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptAlg {
	A256Gcm,
}

impl EncryptAlg {
	/// What readers accept. A new algorithm only needs adding here.
	pub(super) const ALLOWED: [EncryptAlg; 1] = [EncryptAlg::A256Gcm];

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAgreementAlg {
	EcdhEsA256Kw,
}

impl KeyAgreementAlg {
	pub(super) const ALLOWED: [KeyAgreementAlg; 1] =
		[KeyAgreementAlg::EcdhEsA256Kw];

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Typ {
	StepV1,
	PermitV1,
	DataV1,
	PrivateKeyV1,
	EncryptedV1,
}

impl Typ {
	pub fn as_str(&self) -> &'static str {
		match self {
			Typ::StepV1 => "application/wallet-step+cose; v=1",
			Typ::PermitV1 => "application/wallet-session-permit+cwt; v=1",
			Typ::DataV1 => "application/wallet-data+cose; v=1",
			Typ::PrivateKeyV1 => "application/wallet-private-key+cose; v=1",
			Typ::EncryptedV1 => "application/wallet-encrypted+cose; v=1",
		}
	}
}

/// The EC2 curves readers accept. A new curve only needs a variant here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
	P256,
	P384,
	P521,
}

impl Curve {
	pub const ALLOWED: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];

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

#[derive(Debug, Clone, thiserror::Error)]
pub enum CoseError {
	#[error("invalid COSE: {0}")]
	Invalid(&'static str),
	/// Also what an unknown version looks like, since `typ` carries it.
	#[error("unsupported typ")]
	UnsupportedTyp,
	#[error("unsupported algorithm")]
	UnsupportedAlgorithm,
	#[error("unsupported key type or curve")]
	UnsupportedKey,
	#[error("bad signature")]
	BadSignature,
	#[error("signed hash doesn't match the data")]
	DataMismatch,
	#[error("no recipient entry for this key")]
	NoRecipient,
	#[error("decrypt failed")]
	DecryptFailed,
	#[error(transparent)]
	Crypto(#[from] CryptoError),
}
