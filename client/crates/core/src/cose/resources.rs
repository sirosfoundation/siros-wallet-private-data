use crate::deps::crypto::CryptoError;

/// RFC 9596.
pub(super) const TYP: i64 = 16;

/// COSE Hash Envelope.
pub const PAYLOAD_HASH_ALG: i64 = 258;

/// draft-ietf-cose-hpke `ek`: HPKE's encapsulated key. Private use until the
/// draft's label (assumed -4) is registered.
pub const ENCAPSULATED_KEY: i64 = -65648;

pub(super) type Result<T> = std::result::Result<T, CoseError>;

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

#[derive(Debug, Clone, thiserror::Error)]
pub enum CoseError {
	#[error("invalid COSE: {0}")]
	Invalid(&'static str),
	/// Also what an unknown kind of object looks like.
	#[error("unsupported typ")]
	UnsupportedTyp,
	/// The right kind of object, from a version this code doesn't know.
	#[error("unsupported version: {0}")]
	UnsupportedVersion(u8),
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
	#[error("more than one recipient entry for a kid")]
	DuplicateRecipient,
	#[error("decrypt failed")]
	DecryptFailed,
	#[error(transparent)]
	Crypto(#[from] CryptoError),
}
