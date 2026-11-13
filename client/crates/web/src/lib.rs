use serde::Serialize;
use serde_bytes::ByteBuf;
use tsify::Tsify;
use wallet_private_data::trusted_passkey_chain::{self as chain};
use wasm_bindgen::prelude::*;

pub mod crypto;
mod utils;

use crypto::WebCrypto;
use utils::{byte_arrays, js_error};

#[derive(Serialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct CreatedTrustedPasskeyChain {
	#[tsify(type = "Uint8Array")]
	step: ByteBuf,
	#[tsify(type = "Uint8Array")]
	public_key: ByteBuf,
}

/// Creates a new chain with a passkey made from a WebAuthn credential and its PRF output
#[wasm_bindgen(js_name = createChain, unchecked_return_type = "CreatedTrustedPasskeyChain")]
pub async fn create_trusted_passkey_chain(
	crypto: WebCrypto,
	#[wasm_bindgen(js_name = "credentialId")] credential_id: Vec<u8>,
	#[wasm_bindgen(js_name = "prfInput")] prf_input: Vec<u8>,
	#[wasm_bindgen(js_name = "prfOutput")] prf_output: Vec<u8>,
) -> Result<JsValue, JsError> {
	let (passkey, signer, _) =
		chain::Passkey::new(&crypto, credential_id, prf_input, &prf_output)
			.await
			.map_err(js_error)?;
	let public_key = ByteBuf::from(passkey.signing_public_key().to_vec());

	let (_, step) = chain::create_chain(&crypto, passkey, signer.key())
		.await
		.map_err(js_error)?;

	let created = CreatedTrustedPasskeyChain {
		step: ByteBuf::from(step.to_bytes().map_err(js_error)?),
		public_key,
	};

	serde_wasm_bindgen::to_value(&created).map_err(JsError::from)
}

#[derive(Serialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct LoadedTrustedPasskeyChain {
	#[tsify(type = "Uint8Array[]")]
	trusted_passkeys: Vec<ByteBuf>,
	#[tsify(type = "Uint8Array")]
	head_hash: ByteBuf,
}

/// Loads a passkey trust chain from steps and keys
#[wasm_bindgen(js_name = loadTrustedPasskeyChain, unchecked_return_type = "LoadedTrustedPasskeyChain")]
pub async fn load_trusted_passkey_chain(
	crypto: WebCrypto,
	steps: JsValue,
	#[wasm_bindgen(js_name = credentialId)] credential_id: Vec<u8>,
	#[wasm_bindgen(js_name = publicKey)] public_key: Vec<u8>,
	remembered: Option<Vec<u8>>,
) -> Result<JsValue, JsError> {
	let byte_steps = byte_arrays(&steps);
	let packed_steps = byte_steps
		.iter()
		.map(|b| chain::PackedStep::from_bytes(b))
		.collect::<anyhow::Result<Vec<_>>>()
		.map_err(js_error)?;

	let remembered: Option<[u8; 32]> = match remembered {
		None => None,
		Some(bytes) => Some(
			<[u8; 32]>::try_from(bytes.as_slice())
				.map_err(|_| JsError::new("remembered hash must be 32 bytes"))?,
		),
	};

	let chain = chain::load_chain(
		&crypto,
		packed_steps,
		&credential_id,
		&public_key,
		remembered,
	)
	.await
	.map_err(js_error)?;

	let trusted_passkeys = chain
		.trusted_passkeys()
		.map_err(js_error)?
		.iter()
		.map(|p| ByteBuf::from(p.credential_id().to_vec()))
		.collect();
	let head_hash = ByteBuf::from(chain.head_hash().map_err(js_error)?.to_vec());

	let loaded_chain = LoadedTrustedPasskeyChain {
		trusted_passkeys,
		head_hash,
	};

	serde_wasm_bindgen::to_value(&loaded_chain).map_err(JsError::from)
}
