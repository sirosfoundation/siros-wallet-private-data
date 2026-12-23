use js_sys::Reflect;
use siros_wallet_private_data::resources::CoreError;
use wasm_bindgen::prelude::*;

/// The message of a JS error, or of a thrown string.
pub fn message(err: &JsValue) -> String {
	err
		.dyn_ref::<js_sys::Error>()
		.map(|e| String::from(e.message()))
		.or_else(|| err.as_string())
		.unwrap_or_else(|| "crypto call failed".into())
}

/// A JS `Error` with the message, and the code as `error.code`.
pub fn js_error(err: impl CoreError) -> JsValue {
	let error = js_sys::Error::new(&err.to_string());
	// Can't fail: `error` is a plain extensible object.
	let _ = Reflect::set(&error, &"code".into(), &err.code().into());
	error.into()
}

#[allow(dead_code)]
const CHAIN_ERROR_CODES_TS: &str = r#"
/**
 * The `code` on errors thrown by `TrustedPasskeyChain`.
 */
export type TrustedPasskeyChainErrorCode =
	| "rollback_detected"
	| "passkey_not_trusted"
	| "steps_rejected"
	| "invalid_step"
	| "unsupported_version"
	| "unlock_failed"
	| "invalid_input"
	| "internal";
"#;

#[wasm_bindgen(typescript_custom_section)]
const CHAIN_ERROR_CODES: &str = CHAIN_ERROR_CODES_TS;

#[allow(dead_code)]
const SESSION_KEYS_ERROR_CODES_TS: &str = r#"
/**
 * The `code` on errors thrown by session keys and permits.
 */
export type SessionKeysErrorCode =
	| "invalid_permit"
	| "permit_expired"
	| "invalid_keys"
	| "passkey_not_trusted"
	| "invalid_signature"
	| "unsupported_version"
	| "steps_rejected"
	| "invalid_input"
	| "internal";
"#;

#[wasm_bindgen(typescript_custom_section)]
const SESSION_KEYS_ERROR_CODES: &str = SESSION_KEYS_ERROR_CODES_TS;

#[allow(dead_code)]
const PRIVATE_DATA_ERROR_CODES_TS: &str = r#"
/**
 * The `code` on errors thrown by the private data store.
 */
export type PrivateDataErrorCode =
	| "document"
	| "crypto"
	| "already_exists"
	| "update_required"
	| "not_found"
	| "known_setting"
	| "invalid_input"
	| "internal";
"#;

#[wasm_bindgen(typescript_custom_section)]
const PRIVATE_DATA_ERROR_CODES: &str = PRIVATE_DATA_ERROR_CODES_TS;

#[allow(dead_code)]
const ALL_ERROR_CODES_TS: &str = r#"
/**
 * Every `code` an error from this library can have.
 */
export type WalletPrivateDataErrorCode =
	| TrustedPasskeyChainErrorCode
	| SessionKeysErrorCode
	| PrivateDataErrorCode;
"#;

#[wasm_bindgen(typescript_custom_section)]
const ALL_ERROR_CODES: &str = ALL_ERROR_CODES_TS;

#[cfg(test)]
mod tests {
	use siros_wallet_private_data::deps::crypto::CryptoError;
	use siros_wallet_private_data::private_data::private_data::{
		DocumentError, PrivateDataError,
	};
	use siros_wallet_private_data::session_keys::Error as SessionKeysError;
	use siros_wallet_private_data::trusted_passkey_chain::Error as ChainError;

	use super::*;

	#[test]
	fn the_chain_type_lists_every_chain_error_code() {
		let errors = one_of_each_chain_error();

		for error in &errors {
			assert_lists(CHAIN_ERROR_CODES_TS, error.code());
		}
		assert_eq!(literal_count(CHAIN_ERROR_CODES_TS), errors.len());
	}

	#[test]
	fn the_session_keys_type_lists_every_session_keys_error_code() {
		let errors = one_of_each_session_keys_error();

		for error in &errors {
			assert_lists(SESSION_KEYS_ERROR_CODES_TS, error.code());
		}
		assert_eq!(literal_count(SESSION_KEYS_ERROR_CODES_TS), errors.len());
	}

	/// Only `steps_rejected` keeps its code; the session keys list has it.
	#[test]
	fn chain_errors_become_session_keys_codes() {
		for error in one_of_each_chain_error() {
			let converted = SessionKeysError::from(error.clone());
			let expected = match error {
				ChainError::StepsRejected { .. } => "steps_rejected",
				_ => "internal",
			};
			assert_eq!(converted.code(), expected, "{error}");
			assert_lists(SESSION_KEYS_ERROR_CODES_TS, converted.code());
		}
	}

	#[test]
	fn the_combined_type_includes_both_types() {
		assert!(ALL_ERROR_CODES_TS.contains("| TrustedPasskeyChainErrorCode"));
		assert!(ALL_ERROR_CODES_TS.contains("| SessionKeysErrorCode"));
		assert!(ALL_ERROR_CODES_TS.contains("| PrivateDataErrorCode"));
	}

	#[test]
	fn the_private_data_type_lists_every_private_data_error_code() {
		let errors = one_of_each_private_data_error();

		for error in &errors {
			assert_lists(PRIVATE_DATA_ERROR_CODES_TS, error.code());
		}
		assert_eq!(literal_count(PRIVATE_DATA_ERROR_CODES_TS), errors.len());
	}

	fn one_of_each_private_data_error() -> Vec<PrivateDataError> {
		let errors = vec![
			PrivateDataError::Document(DocumentError::Malformed(String::new())),
			PrivateDataError::Crypto(CryptoError::Failed(String::new())),
			PrivateDataError::AlreadyExists,
			PrivateDataError::UpdateRequired,
			PrivateDataError::NotFound,
			PrivateDataError::KnownSetting(String::new()),
			PrivateDataError::InvalidInput(""),
			PrivateDataError::Internal(String::new()),
		];
		for error in &errors {
			// No `_` arm: a new variant won't compile until it's added above.
			match error {
				PrivateDataError::Document(_)
				| PrivateDataError::Crypto(_)
				| PrivateDataError::AlreadyExists
				| PrivateDataError::UpdateRequired
				| PrivateDataError::NotFound
				| PrivateDataError::KnownSetting(_)
				| PrivateDataError::InvalidInput(_)
				| PrivateDataError::Internal(_) => {}
			}
		}
		errors
	}

	fn assert_lists(typescript: &str, code: &str) {
		let literal = format!("| \"{code}\"");
		assert!(typescript.contains(&literal), "{code} is missing");
	}

	fn literal_count(typescript: &str) -> usize {
		typescript.matches("| \"").count()
	}

	fn one_of_each_chain_error() -> Vec<ChainError> {
		let errors = vec![
			ChainError::RollbackDetected,
			ChainError::PasskeyNotTrusted(""),
			ChainError::UnsupportedVersion(1),
			ChainError::StepsRejected {
				rejected: 1,
				reason: Box::new(ChainError::InvalidStep("")),
			},
			ChainError::InvalidStep(""),
			ChainError::UnlockFailed(""),
			ChainError::InvalidInput(""),
			ChainError::Internal(String::new()),
		];
		for error in &errors {
			// No `_` arm: a new variant won't compile until it's added above.
			match error {
				ChainError::RollbackDetected
				| ChainError::PasskeyNotTrusted(_)
				| ChainError::StepsRejected { .. }
				| ChainError::InvalidStep(_)
				| ChainError::UnsupportedVersion(_)
				| ChainError::UnlockFailed(_)
				| ChainError::InvalidInput(_)
				| ChainError::Internal(_) => {}
			}
		}
		errors
	}

	fn one_of_each_session_keys_error() -> Vec<SessionKeysError> {
		let errors = vec![
			SessionKeysError::InvalidPermit(""),
			SessionKeysError::PermitExpired,
			SessionKeysError::InvalidKeys(""),
			SessionKeysError::PasskeyNotTrusted(""),
			SessionKeysError::InvalidSignature(""),
			SessionKeysError::UnsupportedVersion(1),
			SessionKeysError::StepsRejected(String::new()),
			SessionKeysError::InvalidInput(""),
			SessionKeysError::Internal(String::new()),
		];
		for error in &errors {
			// No `_` arm: a new variant won't compile until it's handled here.
			match error {
				SessionKeysError::InvalidPermit(_)
				| SessionKeysError::PermitExpired
				| SessionKeysError::InvalidKeys(_)
				| SessionKeysError::PasskeyNotTrusted(_)
				| SessionKeysError::InvalidSignature(_)
				| SessionKeysError::StepsRejected(_)
				| SessionKeysError::InvalidInput(_)
				| SessionKeysError::Internal(_)
				| SessionKeysError::UnsupportedVersion(_) => {}
			}
		}
		errors
	}
}
