use crate::resources::CoreError;

use super::private_data::PrivateDataError;

impl CoreError for PrivateDataError {
	fn code(&self) -> &'static str {
		match self {
			Self::Document(_) => "document",
			Self::Crypto(_) => "crypto",
			Self::AlreadyExists => "already_exists",
			Self::UpdateRequired => "update_required",
			Self::NotFound => "not_found",
			Self::KnownSetting(_) => "known_setting",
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
