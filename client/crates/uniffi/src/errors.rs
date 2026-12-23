use siros_wallet_private_data::resources::CoreError;
use siros_wallet_private_data::session_keys::Error as SessionKeysError;
use siros_wallet_private_data::trusted_passkey_chain::Error as ChainError;

/// The error every UniFFI function returns: the core error's code to match
/// on, and its message.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum UniffiError {
	#[error("{message}")]
	Failed { code: String, message: String },
}

impl UniffiError {
	pub(crate) fn from_core(error: impl CoreError) -> Self {
		Self::Failed {
			code: error.code().into(),
			message: error.to_string(),
		}
	}
}

impl From<ChainError> for UniffiError {
	fn from(error: ChainError) -> Self {
		Self::from_core(error)
	}
}

impl From<SessionKeysError> for UniffiError {
	fn from(error: SessionKeysError) -> Self {
		Self::from_core(error)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_chain_error_keeps_its_code_and_message() {
		let error = ChainError::InvalidStep("bad link");

		let UniffiError::Failed { code, message } =
			UniffiError::from(error.clone());

		assert_eq!(code, "invalid_step");
		assert_eq!(message, error.to_string());
	}

	#[test]
	fn a_session_keys_error_keeps_its_code_and_message() {
		let error = SessionKeysError::InvalidPermit("bad signature");

		let UniffiError::Failed { code, message } =
			UniffiError::from(error.clone());

		assert_eq!(code, "invalid_permit");
		assert_eq!(message, error.to_string());
	}
}
