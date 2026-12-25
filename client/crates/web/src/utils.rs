use js_sys::Array;
use js_sys::Reflect;
use js_sys::{Promise, Uint8Array};
use siros_wallet_private_data::deps::crypto::{CryptoError, RawKeyPair};
use siros_wallet_private_data::resources::CoreError;
use siros_wallet_private_data::trusted_passkey_chain::Error;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

use crate::clock::WebClock;
use crate::crypto::WebCrypto;
use crate::errors::{js_error, message};

type CryptoResult<T> = std::result::Result<T, CryptoError>;

pub async fn resolve(promise: Promise) -> CryptoResult<JsValue> {
	JsFuture::from(promise)
		.await
		.map_err(|err| CryptoError::Failed(message(&err)))
}

pub async fn bytes(promise: Promise) -> CryptoResult<Vec<u8>> {
	Ok(Uint8Array::new(&resolve(promise).await?).to_vec())
}

pub async fn key_pair(promise: Promise) -> CryptoResult<RawKeyPair> {
	let value = resolve(promise).await?;
	let field = |name: &str| -> CryptoResult<Vec<u8>> {
		let field = Reflect::get(&value, &name.into())
			.map_err(|err| CryptoError::Failed(message(&err)))?;
		Ok(Uint8Array::new(&field).to_vec())
	};
	Ok(RawKeyPair {
		private: field("private")?,
		public: field("public")?,
	})
}

pub fn byte_arrays(value: &JsValue) -> Vec<Vec<u8>> {
	if value.is_undefined() || value.is_null() {
		return Vec::new();
	}
	Array::from(value)
		.iter()
		.map(|v| Uint8Array::new(&v).to_vec())
		.collect()
}

pub fn web_crypto() -> Result<WebCrypto, JsValue> {
	WebCrypto::new().map_err(|err| js_error(Error::Internal(message(&err))))
}

pub fn web_clock() -> WebClock {
	WebClock {}
}

/// The largest integer a JS number holds exactly (`Number.MAX_SAFE_INTEGER`).
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// A JS number of credential uses as a `u32`: rejects NaN, infinity,
/// negatives, fractions and anything over `u32::MAX`, as the caller's
/// `invalid_input` error. A wasm-bindgen `u32` parameter silently wraps
/// these (−1 becomes 4,294,967,295) — and the document materializes a
/// `Vec<bool>` of this length, so a wrapped value is an allocation trap.
pub fn whole_u32<E: CoreError>(
	value: f64,
	message: &'static str,
) -> Result<u32, E> {
	if !value.is_finite()
		|| value < 0.0
		|| value.fract() != 0.0
		|| value > u32::MAX as f64
	{
		return Err(E::invalid_input(message));
	}
	Ok(value as u32)
}

/// A JS number of epoch milliseconds as an `i64`: rejects NaN, infinity,
/// fractions and anything past `Number.MAX_SAFE_INTEGER` (beyond which an
/// f64 cannot hold every integer), as the caller's `invalid_input` error.
pub fn whole_millis<E: CoreError>(
	value: f64,
	message: &'static str,
) -> Result<i64, E> {
	if !value.is_finite()
		|| value.fract() != 0.0
		|| value.abs() > MAX_SAFE_INTEGER
	{
		return Err(E::invalid_input(message));
	}
	Ok(value as i64)
}

/// A JS number of seconds as a `u64`. Rejects NaN, infinity, negative and
/// fractional values, and anything past `Number.MAX_SAFE_INTEGER`, as the
/// caller's `invalid_input` error.
pub fn whole_seconds<E: CoreError>(value: f64) -> Result<u64, E> {
	if !value.is_finite()
		|| value < 0.0
		|| value.fract() != 0.0
		|| value > MAX_SAFE_INTEGER
	{
		return Err(E::invalid_input(
			"seconds must be a whole, non-negative, safe integer",
		));
	}
	Ok(value as u64)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn whole_seconds_accepts_whole_non_negative_numbers() {
		assert_eq!(whole_seconds::<Error>(0.0).ok(), Some(0));
		assert_eq!(whole_seconds::<Error>(86_400.0).ok(), Some(86_400));
		assert_eq!(
			whole_seconds::<Error>(MAX_SAFE_INTEGER).ok(),
			Some(9_007_199_254_740_991)
		);
	}

	#[test]
	fn whole_u32_accepts_whole_non_negative_numbers() {
		assert_eq!(whole_u32::<Error>(0.0, "bad").ok(), Some(0));
		assert_eq!(
			whole_u32::<Error>(u32::MAX as f64, "bad").ok(),
			Some(u32::MAX)
		);
	}

	#[test]
	fn whole_u32_rejects_everything_else() {
		// -1 wraps to 4294967295 in JS's ToUint32 — the exact trap this
		// guard exists for (the document materializes a Vec<bool> of the
		// length).
		for value in [
			-1.0,
			-0.5,
			0.5,
			u32::MAX as f64 + 1.0,
			f64::NAN,
			f64::INFINITY,
			f64::NEG_INFINITY,
		] {
			match whole_u32::<Error>(value, "bad") {
				Ok(_) => panic!("{value} was accepted"),
				Err(error) => assert_eq!(error.code(), "invalid_input", "{value}"),
			}
		}
	}

	#[test]
	fn whole_millis_accepts_whole_safe_integers() {
		assert_eq!(whole_millis::<Error>(0.0, "bad").ok(), Some(0));
		assert_eq!(
			whole_millis::<Error>(MAX_SAFE_INTEGER, "bad").ok(),
			Some(MAX_SAFE_INTEGER as i64)
		);
		// Pre-epoch timestamps are legitimately negative.
		assert_eq!(
			whole_millis::<Error>(-MAX_SAFE_INTEGER, "bad").ok(),
			Some(-MAX_SAFE_INTEGER as i64)
		);
	}

	#[test]
	fn whole_millis_rejects_everything_else() {
		for value in [
			0.5,
			-0.5,
			MAX_SAFE_INTEGER + 2.0,
			-MAX_SAFE_INTEGER - 2.0,
			f64::NAN,
			f64::INFINITY,
		] {
			match whole_millis::<Error>(value, "bad") {
				Ok(_) => panic!("{value} was accepted"),
				Err(error) => assert_eq!(error.code(), "invalid_input", "{value}"),
			}
		}
	}

	#[test]
	fn whole_seconds_rejects_everything_else() {
		for value in [
			-1.0,
			-0.5,
			0.5,
			86_400.25,
			MAX_SAFE_INTEGER + 2.0,
			f64::NAN,
			f64::INFINITY,
			f64::NEG_INFINITY,
		] {
			match whole_seconds::<Error>(value) {
				Ok(_) => panic!("{value} was accepted"),
				Err(error) => assert_eq!(error.code(), "invalid_input", "{value}"),
			}
		}
	}
}
