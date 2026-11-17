use crate::deps::crypto::CryptoError;

/// All core submodules should have their own error type that
/// implements this trait. This trait defines common errors.
pub trait CoreError: std::fmt::Display + From<CryptoError> {
	fn code(&self) -> &'static str;
	fn invalid_input(message: &'static str) -> Self;
	fn internal(message: String) -> Self;
}
