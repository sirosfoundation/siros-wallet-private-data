use anyhow::{Result, anyhow};
use js_sys::Array;
use js_sys::Reflect;
use js_sys::{Promise, Uint8Array};
use siros_wallet_private_data::deps::crypto::KeyPair;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

pub async fn resolve(promise: Promise) -> Result<JsValue> {
	JsFuture::from(promise)
		.await
		.map_err(|err| anyhow!(message(&err)))
}

pub async fn bytes(promise: Promise) -> Result<Vec<u8>> {
	Ok(Uint8Array::new(&resolve(promise).await?).to_vec())
}

pub async fn key_pair(promise: Promise) -> Result<KeyPair> {
	let value = resolve(promise).await?;
	let field = |name: &str| -> Result<Vec<u8>> {
		let field = Reflect::get(&value, &name.into())
			.map_err(|err| anyhow!(message(&err)))?;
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

pub fn js_error(err: anyhow::Error) -> JsError {
	JsError::new(&format!("{err:#}"))
}
