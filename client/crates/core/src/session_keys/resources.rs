use crate::{
	cose::resources::CoseError, deps::crypto::CryptoError, hash::HashError,
	resources::CoreError, trusted_passkey_chain::Error as ChainError,
};

/// Errors for session keys and permits
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
	/// a permit can't be parsed, isn't signed by a passkey in the named step,
	/// or has a bad signature
	#[error("invalid permit: {0}")]
	InvalidPermit(&'static str),
	/// the permit is expired
	#[error("permit expired")]
	PermitExpired,
	/// the session keys can't be parsed or are mismatched.
	#[error("invalid keys: {0}")]
	InvalidKeys(&'static str),
	/// the passkey isn't trusted in the chain's last step
	#[error("passkey not trusted: {0}")]
	PasskeyNotTrusted(&'static str),
	/// a signature didn't verify
	#[error("invalid signature: {0}")]
	InvalidSignature(&'static str),
	/// unsupported version
	#[error("unsupported version: {0}")]
	UnsupportedVersion(u8),
	/// writing is blocked because steps after the chain's last good one were
	/// rejected.
	#[error("{0}")]
	StepsRejected(String),
	/// invalid input
	#[error("invalid input: {0}")]
	InvalidInput(&'static str),
	/// internal error
	#[error("internal error: {0}")]
	Internal(String),
}

impl CoreError for Error {
	fn code(&self) -> &'static str {
		match self {
			Self::InvalidPermit(_) => "invalid_permit",
			Self::PermitExpired => "permit_expired",
			Self::InvalidKeys(_) => "invalid_keys",
			Self::PasskeyNotTrusted(_) => "passkey_not_trusted",
			Self::InvalidSignature(_) => "invalid_signature",
			Self::UnsupportedVersion(_) => "unsupported_version",
			Self::StepsRejected(_) => "steps_rejected",
			Self::InvalidInput(_) => "invalid_input",
			Self::Internal(_) => "internal",
		}
	}

	fn invalid_input(message: &'static str) -> Self {
		Self::InvalidInput(message)
	}

	fn internal(message: String) -> Self {
		Self::Internal(message)
	}
}

impl From<CryptoError> for Error {
	fn from(e: CryptoError) -> Self {
		Self::Internal(e.to_string())
	}
}

impl From<ChainError> for Error {
	fn from(e: ChainError) -> Self {
		match e {
			ChainError::StepsRejected { .. } => Self::StepsRejected(e.to_string()),
			other => Self::Internal(other.to_string()),
		}
	}
}

impl From<HashError> for Error {
	fn from(e: HashError) -> Self {
		match e {
			HashError::UnsupportedAlgorithm(_) => {
				Self::InvalidInput("unsupported hash algorithm")
			}
			HashError::Invalid(reason) => Self::InvalidInput(reason),
		}
	}
}

impl From<CoseError> for Error {
	fn from(e: CoseError) -> Self {
		match e {
			CoseError::Crypto(e) => Self::Internal(e.to_string()),
			CoseError::BadSignature => Self::InvalidSignature("bad signature"),
			CoseError::DecryptFailed => Self::InvalidInput("can't decrypt"),
			CoseError::NoRecipient => Self::InvalidInput("no entry for this session"),
			CoseError::DuplicateRecipient => {
				Self::InvalidInput("duplicate recipient")
			}
			CoseError::UnsupportedTyp => Self::InvalidInput("unsupported typ"),
			CoseError::UnsupportedVersion(version) => {
				Self::UnsupportedVersion(version)
			}
			CoseError::UnsupportedAlgorithm => {
				Self::InvalidInput("unsupported algorithm")
			}
			CoseError::UnsupportedKey => Self::InvalidInput("unsupported key"),
			CoseError::DataMismatch => {
				Self::InvalidSignature("signed hash doesn't match the data")
			}
			CoseError::Invalid(reason) => Self::InvalidInput(reason),
		}
	}
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
