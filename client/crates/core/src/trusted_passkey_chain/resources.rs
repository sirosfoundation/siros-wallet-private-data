use crate::{deps::crypto::CryptoError, hash::HashError, resources::CoreError};

/// Errors for trusted passkey chain
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
	/// load can't find the remembered step
	#[error("rollback detected: the remembered step isn't in the chain")]
	RollbackDetected,
	/// this passkey isn't in the chain (removed, or never added)
	#[error("passkey not trusted: {0}")]
	PasskeyNotTrusted(&'static str),
	/// writing is blocked because later steps were rejected
	#[error("{rejected} steps after the last good one were rejected: {reason}")]
	StepsRejected { rejected: usize, reason: Box<Error> },
	/// a step can't be parsed or breaks the rules
	#[error("invalid step: {0}")]
	InvalidStep(&'static str),
	/// unsupported version
	#[error("unsupported version: {0}")]
	UnsupportedVersion(u8),
	/// the PRF output doesn't unlock the keys
	#[error("unlock failed: {0}")]
	UnlockFailed(&'static str),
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
			Error::RollbackDetected => "rollback_detected",
			Error::PasskeyNotTrusted(_) => "passkey_not_trusted",
			Error::StepsRejected { .. } => "steps_rejected",
			Error::InvalidStep(_) => "invalid_step",
			Error::UnlockFailed(_) => "unlock_failed",
			Error::Internal(_) => "internal",
			Error::InvalidInput(_) => "invalid_input",
			Error::UnsupportedVersion(_) => "unsupported_version",
		}
	}

	fn invalid_input(message: &'static str) -> Self {
		Error::InvalidInput(message)
	}
	fn internal(message: String) -> Self {
		Error::Internal(message)
	}
}

impl From<CryptoError> for Error {
	fn from(error: CryptoError) -> Self {
		Error::Internal(error.to_string())
	}
}

impl From<HashError> for Error {
	fn from(e: HashError) -> Self {
		Error::Internal(e.to_string())
	}
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
