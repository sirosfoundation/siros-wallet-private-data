use crate::deps::crypto::CryptoError;

pub trait CoreError: std::fmt::Display + From<CryptoError> {
	fn code(&self) -> &'static str;
	fn invalid_input(message: &'static str) -> Self;
	fn internal(message: String) -> Self;
}

// #[derive(Debug, Clone, thiserror::Error)]
// pub enum Error {
// 	/// wrong argument, like a hash that isn't 32 bytes
// 	#[error("invalid input: {0}")]
// 	InvalidInput(&'static str),
// 	/// anything else
// 	#[error("internal error: {0}")]
// 	Internal(String),
// 	/// load can't find the remembered step
// 	#[error("rollback detected: the remembered step isn't in the chain")]
// 	ChainRollbackDetected,
// 	/// this passkey isn't in the chain (removed, or never added)
// 	#[error("passkey not trusted: {0}")]
// 	PasskeyNotTrusted(&'static str),
// 	/// writing is blocked because later steps were rejected
// 	#[error("{rejected} steps after the last good one were rejected: {reason}")]
// 	StepsRejected { rejected: usize, reason: Box<Error> },
// 	/// a step can't be parsed or breaks the rules
// 	#[error("invalid step: {0}")]
// 	InvalidStep(&'static str),
// 	/// the PRF output doesn't unlock the keys
// 	#[error("unlock failed: {0}")]
// 	UnlockFailed(&'static str),
// }

// impl ErrorCode for Error {
// 	fn code(&self) -> &'static str {
// 		match self {
// 			Error::InvalidInput(_) => "invalid_input",
// 			Error::Internal(_) => "internal",
// 			Error::ChainRollbackDetected => "rollback_detected",
// 			Error::PasskeyNotTrusted(_) => "passkey_not_trusted",
// 			Error::StepsRejected { .. } => "steps_rejected",
// 			Error::InvalidStep(_) => "invalid_step",
// 			Error::UnlockFailed(_) => "unlock_failed",
// 		}
// 	}
// }

// impl From<CryptoError> for Error {
// 	fn from(error: CryptoError) -> Self {
// 		Error::Internal(error.to_string())
// 	}
// }

// pub type Result<T> = std::result::Result<T, Error>;
