use js_sys::Array;
use js_sys::Reflect;
use js_sys::{Promise, Uint8Array};
use siros_wallet_private_data::deps::crypto::{CryptoError, KeyPair};
use siros_wallet_private_data::resources::CoreError;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

type CryptoResult<T> = std::result::Result<T, CryptoError>;

pub async fn resolve(promise: Promise) -> CryptoResult<JsValue> {
	JsFuture::from(promise)
		.await
		.map_err(|err| CryptoError::Failed(message(&err)))
}

pub async fn bytes(promise: Promise) -> CryptoResult<Vec<u8>> {
	Ok(Uint8Array::new(&resolve(promise).await?).to_vec())
}

pub async fn key_pair(promise: Promise) -> CryptoResult<KeyPair> {
	let value = resolve(promise).await?;
	let field = |name: &str| -> CryptoResult<Vec<u8>> {
		let field = Reflect::get(&value, &name.into())
			.map_err(|err| CryptoError::Failed(message(&err)))?;
		Ok(Uint8Array::new(&field).to_vec())
	};
	Ok(KeyPair {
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
