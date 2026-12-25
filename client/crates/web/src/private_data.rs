use siros_wallet_private_data::private_data::private_data::{
	Credential as CoreCredential, Keypair as CoreKeypair,
	Metadata as CoreMetadata, Presentation as CorePresentation, PrivateData,
	PrivateDataError, Setting as CoreSetting, Settings as CoreSettings,
	any_to_json, json_to_any,
};
use siros_wallet_private_data::resources::CoreError;

use crate::crypto::WebCrypto;
use crate::errors::js_error;
use crate::utils::{web_crypto, whole_millis, whole_u32};

use wasm_bindgen::prelude::*;

/// The wallet's private data: a CRDT document (Yrs) with versioned sections
/// — credentials, keypairs, presentations, settings, extensions. The wasm
/// twin of the uniffi `PrivateDataStore`: the same core document, the same
/// JSON-text bridge for structured values, the same error codes.
///
/// The host — the web app — owns this object's lifecycle: it creates or
/// loads it from the state it saved (in IndexedDB, or a snapshot from the
/// backend), reads and writes its sections, and sends the returned
/// updates to its other sessions. `apply` of a remote update returns the
/// names of the sections it changed, so the host knows what to read again.
///
/// JSON object key order is not preserved through the document (its maps
/// are hash maps) — values round-trip by value, not by spelling.
#[wasm_bindgen]
pub struct PrivateDataStore {
	inner: PrivateData,
	crypto: WebCrypto,
}

#[wasm_bindgen]
impl PrivateDataStore {
	/// A fresh, empty document — used once, when a wallet is first set up.
	#[wasm_bindgen(constructor)]
	pub fn new() -> Result<Self, JsValue> {
		Ok(Self {
			inner: PrivateData::new(),
			crypto: web_crypto()?,
		})
	}

	/// Loads the document from the state the host saved (or a snapshot from
	/// the backend).
	#[wasm_bindgen(js_name = "fromState")]
	pub fn load(state: Vec<u8>) -> Result<Self, JsValue> {
		Ok(Self {
			inner: PrivateData::load(&state).map_err(js_error)?,
			crypto: web_crypto()?,
		})
	}

	/// The document's state, to store locally and to use as a snapshot for
	/// the backend.
	pub fn save(&self) -> Vec<u8> {
		self.inner.save()
	}

	/// Applies a remote session's update. Returns the names of the sections
	/// that changed (e.g. "credentials.v1"), so the host knows what to read
	/// again.
	pub fn apply(&mut self, update: Vec<u8>) -> Result<Vec<String>, JsValue> {
		self.inner.apply(&update).map_err(js_error)
	}

	/// Whether this client knows every schema the document requires — a
	/// document from a newer client can be read but not written.
	#[wasm_bindgen(js_name = "canWrite")]
	pub fn can_write(&self) -> bool {
		self.inner.can_write()
	}

	// ─── Credentials ────────────────────────────────────────────────────

	/// The document's credentials, by the ids the document assigned.
	pub fn credentials(&self) -> Result<Vec<PrivateDataCredential>, JsValue> {
		Ok(
			self
				.inner
				.credentials()
				.map_err(js_error)?
				.into_iter()
				.map(|(id, credential)| PrivateDataCredential::new(id, credential))
				.collect(),
		)
	}

	/// Adds a credential; the document assigns its id. Returns the id and
	/// the update to send to the host's other sessions.
	#[wasm_bindgen(js_name = "addCredential")]
	pub async fn add_credential(
		&mut self,
		credential: PrivateDataCredentialInput,
	) -> Result<PrivateDataCredentialAddition, JsValue> {
		let credential = credential.into_core().map_err(js_error)?;
		let (id, update) = self
			.inner
			.add_credential(&self.crypto, credential)
			.await
			.map_err(js_error)?;
		Ok(PrivateDataCredentialAddition {
			id: id.to_string(),
			update,
		})
	}

	/// Records one use of a credential. Returns the update to send.
	#[wasm_bindgen(js_name = "recordCredentialUse")]
	pub fn record_credential_use(
		&mut self,
		id: String,
	) -> Result<Vec<u8>, JsValue> {
		let id = parse_uuid(&id).map_err(js_error)?;
		self.inner.record_credential_use(id).map_err(js_error)
	}

	/// Deletes a credential by id. Returns the update to send.
	#[wasm_bindgen(js_name = "deleteCredential")]
	pub fn delete_credential(&mut self, id: String) -> Result<Vec<u8>, JsValue> {
		let id = parse_uuid(&id).map_err(js_error)?;
		self.inner.delete_credential(id).map_err(js_error)
	}

	// ─── Keypairs ───────────────────────────────────────────────────────

	/// The document's keypairs, by kid.
	pub fn keypairs(&self) -> Result<Vec<PrivateDataKeypair>, JsValue> {
		Ok(
			self
				.inner
				.keypairs()
				.map_err(js_error)?
				.into_iter()
				.map(|(kid, keypair)| PrivateDataKeypair::new(kid, keypair))
				.collect(),
		)
	}

	/// Adds a keypair under `kid`; an existing kid is refused. Returns the
	/// update to send.
	#[wasm_bindgen(js_name = "addKeypair")]
	pub fn add_keypair(
		&mut self,
		kid: String,
		keypair: PrivateDataKeypairInput,
	) -> Result<Vec<u8>, JsValue> {
		let keypair = keypair.into_core().map_err(js_error)?;
		self.inner.add_keypair(&kid, keypair).map_err(js_error)
	}

	/// Adds a presentation; the document assigns its id. Returns the id
	/// and the update to send to the host's other sessions.
	#[wasm_bindgen(js_name = "addPresentation")]
	pub async fn add_presentation(
		&mut self,
		presentation: PrivateDataPresentationInput,
	) -> Result<PrivateDataPresentationAddition, JsValue> {
		let presentation = presentation.into_core().map_err(js_error)?;
		let (id, update) = self
			.inner
			.add_presentation(&self.crypto, presentation)
			.await
			.map_err(js_error)?;
		Ok(PrivateDataPresentationAddition {
			id: id.to_string(),
			update,
		})
	}

	/// Deletes a keypair by kid. Returns the update to send.
	#[wasm_bindgen(js_name = "deleteKeypair")]
	pub fn delete_keypair(&mut self, kid: String) -> Result<Vec<u8>, JsValue> {
		self.inner.delete_keypair(&kid).map_err(js_error)
	}

	// ─── Presentations ──────────────────────────────────────────────────

	/// The document's presentations, by the ids the document assigned.
	pub fn presentations(&self) -> Result<Vec<PrivateDataPresentation>, JsValue> {
		Ok(
			self
				.inner
				.presentations()
				.map_err(js_error)?
				.into_iter()
				.map(|(id, presentation)| {
					PrivateDataPresentation::new(id, presentation)
				})
				.collect(),
		)
	}

	/// Deletes a presentation by id. Returns the update to send.
	#[wasm_bindgen(js_name = "deletePresentation")]
	pub fn delete_presentation(
		&mut self,
		id: String,
	) -> Result<Vec<u8>, JsValue> {
		let id = parse_uuid(&id).map_err(js_error)?;
		self.inner.delete_presentation(id).map_err(js_error)
	}

	// ─── Settings ───────────────────────────────────────────────────────

	/// Every setting: the refresh-token max age, and any other setting by
	/// name (its value as JSON text).
	pub fn settings(&self) -> Result<PrivateDataSettings, JsValue> {
		Ok(self.inner.settings().map_err(js_error)?.into())
	}

	/// Updates one setting. Returns the update to send.
	#[wasm_bindgen(js_name = "updateSetting")]
	pub fn update_setting(
		&mut self,
		name: String,
		value: String,
	) -> Result<Vec<u8>, JsValue> {
		let setting = setting_from_parts(name, value).map_err(js_error)?;
		self.inner.update_settings(setting).map_err(js_error)
	}

	// ─── Extensions ─────────────────────────────────────────────────────

	/// The extension namespace's entries.
	pub fn extension(
		&self,
		namespace: String,
	) -> Result<Vec<PrivateDataExtensionEntry>, JsValue> {
		Ok(
			self
				.inner
				.extension(&namespace)
				.map_err(js_error)?
				.into_iter()
				.map(|(key, value)| PrivateDataExtensionEntry { key, value })
				.collect(),
		)
	}

	/// Sets one extension entry. Returns the update to send.
	#[wasm_bindgen(js_name = "setExtension")]
	pub fn set_extension(
		&mut self,
		namespace: String,
		key: String,
		value: String,
	) -> Result<Vec<u8>, JsValue> {
		self
			.inner
			.set_extension(&namespace, &key, &value)
			.map_err(js_error)
	}
}

// ─── The input records ─────────────────────────────────────────────────

/// One metadata entry of a credential the host adds: the kind and the
/// value, as JSON text. An opaque handle: the host builds it with the
/// constructor and passes it to `addCredential` (public fields on a
/// struct passed as an argument would be structurally copied, which
/// needs `Copy` field types).
#[wasm_bindgen]
pub struct PrivateDataMetadataInput {
	kind: String,
	/// The metadata's value, as JSON text.
	value: String,
}

#[wasm_bindgen]
impl PrivateDataMetadataInput {
	#[wasm_bindgen(constructor)]
	pub fn new(kind: String, value: String) -> Self {
		Self { kind, value }
	}
}

/// A credential as the host hands it to `addCredential`: the credential
/// bytes, its metadata entries, and the placement members. The document
/// assigns the id. An opaque handle, like
/// [PrivateDataMetadataInput].
///
/// `usage` crosses as a JS number: wasm-bindgen's `u32` parameter would
/// silently wrap a negative (−1 → 4294967295) or truncate a fraction,
/// and the document materializes a `Vec<bool>` of that length — so the
/// constructor takes the raw `f64` and validates finiteness, integrality
/// and the unsigned range itself, as the typed `invalid_input` refusal.
#[wasm_bindgen]
pub struct PrivateDataCredentialInput {
	credential: Vec<u8>,
	metadata: Vec<PrivateDataMetadataInput>,
	issuer_identifier: String,
	credential_configuration_id: String,
	batch_id: String,
	format: String,
	kid: String,
	usage: u32,
}

#[wasm_bindgen]
impl PrivateDataCredentialInput {
	/// The eight parameters are the credential record's eight members
	/// (the document assigns the id); the .d.ts names them, so the
	/// constructor is self-documenting at the call site.
	#[allow(clippy::too_many_arguments)]
	#[wasm_bindgen(constructor)]
	pub fn new(
		credential: Vec<u8>,
		metadata: Vec<PrivateDataMetadataInput>,
		#[wasm_bindgen(js_name = "issuerIdentifier")] issuer_identifier: String,
		#[wasm_bindgen(js_name = "credentialConfigurationId")]
		credential_configuration_id: String,
		#[wasm_bindgen(js_name = "batchId")] batch_id: String,
		format: String,
		kid: String,
		#[wasm_bindgen(js_name = "usage")] usage: f64,
	) -> Result<Self, JsValue> {
		let usage = whole_u32::<PrivateDataError>(
			usage,
			"usage must be a whole, non-negative 32-bit number",
		)
		.map_err(js_error)?;
		Ok(Self {
			credential,
			metadata,
			issuer_identifier,
			credential_configuration_id,
			batch_id,
			format,
			kid,
			usage,
		})
	}

	/// The document's form of this host-supplied credential. Every value
	/// that has a document type (the batch id, the metadata values) is
	/// validated here: a malformed value is the typed `invalid_input`
	/// refusal, never a JS exception without a code.
	fn into_core(self) -> Result<CoreCredential, PrivateDataError> {
		Ok(CoreCredential {
			credential: self.credential,
			metadata: self
				.metadata
				.into_iter()
				.map(|m| {
					Ok(CoreMetadata {
						kind: m.kind,
						value: json_to_any(&m.value)?,
					})
				})
				.collect::<Result<Vec<_>, PrivateDataError>>()?,
			issuer_identifier: self.issuer_identifier,
			credential_configuration_id: self.credential_configuration_id,
			batch_id: parse_uuid(&self.batch_id)?,
			format: self.format,
			kid: self.kid,
			usage: self.usage,
		})
	}
}

/// A keypair as the host hands it to `addKeypair`. The JWKs are JSON text.
/// An opaque handle, like [PrivateDataMetadataInput].
#[wasm_bindgen]
pub struct PrivateDataKeypairInput {
	alg: String,
	did: String,
	/// The public JWK, as JSON text.
	public_key: String,
	/// The private JWK, as JSON text.
	private_key: String,
}
#[wasm_bindgen]
impl PrivateDataKeypairInput {
	#[wasm_bindgen(constructor)]
	pub fn new(
		alg: String,
		did: String,
		#[wasm_bindgen(js_name = "publicKey")] public_key: String,
		#[wasm_bindgen(js_name = "privateKey")] private_key: String,
	) -> Self {
		Self {
			alg,
			did,
			public_key,
			private_key,
		}
	}

	/// The document's form of this host-supplied keypair. A JWK that isn't
	/// JSON text is the typed `invalid_input` refusal.
	fn into_core(self) -> Result<CoreKeypair, PrivateDataError> {
		Ok(CoreKeypair {
			alg: self.alg,
			did: self.did,
			public_key: json_to_any(&self.public_key)?,
			private_key: json_to_any(&self.private_key)?,
		})
	}
}

/// A presentation as the host hands it to `addPresentation`: the
/// transaction's id, the timestamp (epoch milliseconds, a whole JS number
/// within the safe-integer range — validated, never silently coerced),
/// the presentation bytes, the audience, and the ids of the credentials
/// it used. The document assigns the presentation's own id. An opaque
/// handle, like [PrivateDataMetadataInput].
#[wasm_bindgen]
pub struct PrivateDataPresentationInput {
	transaction_id: String,
	timestamp: i64,
	data: Vec<u8>,
	audience: String,
	used_credential_ids: Vec<String>,
}

#[wasm_bindgen]
impl PrivateDataPresentationInput {
	#[wasm_bindgen(constructor)]
	pub fn new(
		#[wasm_bindgen(js_name = "transactionId")] transaction_id: String,
		#[wasm_bindgen(js_name = "timestamp")] timestamp: f64,
		data: Vec<u8>,
		audience: String,
		#[wasm_bindgen(js_name = "usedCredentialIds")] used_credential_ids: Vec<
			String,
		>,
	) -> Result<Self, JsValue> {
		let timestamp = whole_millis::<PrivateDataError>(
			timestamp,
			"the timestamp must be whole milliseconds within the safe-integer range",
		)
		.map_err(js_error)?;
		Ok(Self {
			transaction_id,
			timestamp,
			data,
			audience,
			used_credential_ids,
		})
	}

	/// The document's form of this host-supplied presentation. Every value
	/// that has a document type (the transaction id, the used-credential
	/// ids) is validated here: a malformed value is the typed
	/// `invalid_input` refusal, never a JS exception without a code.
	fn into_core(self) -> Result<CorePresentation, PrivateDataError> {
		Ok(CorePresentation {
			transaction_id: parse_uuid(&self.transaction_id)?,
			timestamp: self.timestamp,
			data: self.data,
			audience: self.audience,
			used_credential_ids: self
				.used_credential_ids
				.iter()
				.map(|id| parse_uuid(id))
				.collect::<Result<Vec<_>, PrivateDataError>>()?,
		})
	}
}

// ─── The output records ────────────────────────────────────────────────

/// A credential as the host reads it back: the credential bytes, its
/// metadata entries (values as JSON text), and the placement members.
#[wasm_bindgen(getter_with_clone)]
pub struct PrivateDataCredential {
	#[wasm_bindgen(readonly, js_name = "id")]
	pub id: String,
	#[wasm_bindgen(readonly)]
	pub credential: Vec<u8>,
	#[wasm_bindgen(readonly)]
	pub metadata: Vec<PrivateDataMetadata>,
	#[wasm_bindgen(readonly, js_name = "issuerIdentifier")]
	pub issuer_identifier: String,
	#[wasm_bindgen(readonly, js_name = "credentialConfigurationId")]
	pub credential_configuration_id: String,
	#[wasm_bindgen(readonly, js_name = "batchId")]
	pub batch_id: String,
	#[wasm_bindgen(readonly)]
	pub format: String,
	#[wasm_bindgen(readonly)]
	pub kid: String,
	/// How many times this credential has been presented.
	#[wasm_bindgen(readonly)]
	pub usage: u32,
}

impl PrivateDataCredential {
	fn new(id: uuid::Uuid, credential: CoreCredential) -> Self {
		Self {
			id: id.to_string(),
			credential: credential.credential,
			metadata: credential
				.metadata
				.into_iter()
				.map(|m| PrivateDataMetadata {
					kind: m.kind,
					value: any_to_json(m.value),
				})
				.collect(),
			issuer_identifier: credential.issuer_identifier,
			credential_configuration_id: credential.credential_configuration_id,
			batch_id: credential.batch_id.to_string(),
			format: credential.format,
			kid: credential.kid,
			usage: credential.usage,
		}
	}
}

/// One metadata entry, with its value as JSON text.
#[derive(Clone)]
#[wasm_bindgen(getter_with_clone)]
pub struct PrivateDataMetadata {
	#[wasm_bindgen(readonly)]
	pub kind: String,
	/// The metadata's value, as JSON text.
	#[wasm_bindgen(readonly)]
	pub value: String,
}

/// The result of adding a credential: the assigned id and the update to
/// send to the host's other sessions.
#[wasm_bindgen(getter_with_clone)]
pub struct PrivateDataCredentialAddition {
	#[wasm_bindgen(readonly, js_name = "id")]
	pub id: String,
	#[wasm_bindgen(readonly)]
	pub update: Vec<u8>,
}

/// The result of adding a presentation: the assigned id and the update to
/// send to the host's other sessions.
#[wasm_bindgen(getter_with_clone)]
pub struct PrivateDataPresentationAddition {
	#[wasm_bindgen(readonly, js_name = "id")]
	pub id: String,
	#[wasm_bindgen(readonly)]
	pub update: Vec<u8>,
}

/// A keypair as the host reads it back. The JWKs are JSON text.
#[wasm_bindgen(getter_with_clone)]
pub struct PrivateDataKeypair {
	#[wasm_bindgen(readonly, js_name = "kid")]
	pub kid: String,
	#[wasm_bindgen(readonly)]
	pub alg: String,
	#[wasm_bindgen(readonly)]
	pub did: String,
	/// The public JWK, as JSON text.
	#[wasm_bindgen(readonly, js_name = "publicKey")]
	pub public_key: String,
	/// The private JWK, as JSON text.
	#[wasm_bindgen(readonly, js_name = "privateKey")]
	pub private_key: String,
}

impl PrivateDataKeypair {
	fn new(kid: String, keypair: CoreKeypair) -> Self {
		Self {
			kid,
			alg: keypair.alg,
			did: keypair.did,
			public_key: any_to_json(keypair.public_key),
			private_key: any_to_json(keypair.private_key),
		}
	}
}

/// A presentation as the host reads it back.
#[wasm_bindgen(getter_with_clone)]
pub struct PrivateDataPresentation {
	#[wasm_bindgen(readonly, js_name = "id")]
	pub id: String,
	#[wasm_bindgen(readonly, js_name = "transactionId")]
	pub transaction_id: String,
	/// Milliseconds since the Unix epoch, as a JS number (exact far past
	/// the year 200000).
	#[wasm_bindgen(readonly)]
	pub timestamp: f64,
	#[wasm_bindgen(readonly)]
	pub data: Vec<u8>,
	#[wasm_bindgen(readonly)]
	pub audience: String,
	#[wasm_bindgen(readonly, js_name = "usedCredentialIds")]
	pub used_credential_ids: Vec<String>,
}

impl PrivateDataPresentation {
	fn new(id: uuid::Uuid, presentation: CorePresentation) -> Self {
		Self {
			id: id.to_string(),
			transaction_id: presentation.transaction_id.to_string(),
			timestamp: presentation.timestamp as f64,
			data: presentation.data,
			audience: presentation.audience,
			used_credential_ids: presentation
				.used_credential_ids
				.into_iter()
				.map(|id| id.to_string())
				.collect(),
		}
	}
}

/// Every setting: the refresh-token max age, and any other setting by
/// name (its value as JSON text).
#[wasm_bindgen(getter_with_clone)]
pub struct PrivateDataSettings {
	#[wasm_bindgen(readonly, js_name = "openidRefreshTokenMaxAgeSeconds")]
	pub openid_refresh_token_max_age_seconds: Option<u32>,
	#[wasm_bindgen(readonly)]
	pub other: Vec<PrivateDataSettingsEntry>,
}

impl From<CoreSettings> for PrivateDataSettings {
	fn from(value: CoreSettings) -> Self {
		Self {
			openid_refresh_token_max_age_seconds: value
				.openid_refresh_token_max_age_seconds,
			other: value
				.other
				.into_iter()
				.map(|(name, value)| PrivateDataSettingsEntry {
					name,
					value: any_to_json(value),
				})
				.collect(),
		}
	}
}

#[derive(Clone)]
#[wasm_bindgen(getter_with_clone)]
pub struct PrivateDataSettingsEntry {
	#[wasm_bindgen(readonly)]
	pub name: String,
	/// The setting's value, as JSON text.
	#[wasm_bindgen(readonly)]
	pub value: String,
}

#[wasm_bindgen(getter_with_clone)]
pub struct PrivateDataExtensionEntry {
	#[wasm_bindgen(readonly)]
	pub key: String,
	#[wasm_bindgen(readonly)]
	pub value: String,
}

// ─── The helpers ──────────────────────────────────────────────────────

fn parse_uuid(id: &str) -> Result<uuid::Uuid, PrivateDataError> {
	id.parse()
		.map_err(|_| PrivateDataError::invalid_input("the id is not a UUID"))
}

/// One setting update from its host-supplied parts: either the
/// refresh-token max age ("null" clears it), or a named setting whose
/// value is JSON text.
fn setting_from_parts(
	name: String,
	value: String,
) -> Result<CoreSetting, PrivateDataError> {
	if name == "openid_refresh_token_max_age_seconds" {
		let parsed: Option<u32> = if value == "null" {
			None
		} else {
			Some(value.parse().map_err(|_| {
				PrivateDataError::invalid_input("the max age is not a number")
			})?)
		};
		return Ok(CoreSetting::OpenidRefreshTokenMaxAgeSeconds(parsed));
	}
	Ok(CoreSetting::Other(name, json_to_any(&value)?))
}

#[cfg(test)]
mod tests {
	//! These cover the host-text conversions — everything of this wrapper
	//! that runs without the browser's WebCrypto. The document behavior
	//! they feed is covered by core's tests, and the same conversions run
	//! in the uniffi crate's tests on the other side of the FFI.

	use super::*;

	fn code(error: PrivateDataError) -> &'static str {
		error.code()
	}

	#[test]
	fn a_valid_id_parses_and_a_garbage_one_is_invalid_input() {
		let id = uuid::Uuid::nil().to_string();
		assert_eq!(parse_uuid(&id).unwrap(), uuid::Uuid::nil());
		assert_eq!(code(parse_uuid("not-a-uuid").unwrap_err()), "invalid_input");
	}

	#[test]
	fn a_credential_converts_to_the_document_form() {
		let credential = PrivateDataCredentialInput {
			credential: b"the credential bytes".to_vec(),
			metadata: vec![PrivateDataMetadataInput {
				kind: "display".to_string(),
				value: r#"{"name":"Diploma"}"#.to_string(),
			}],
			issuer_identifier: "did:web:issuer.example".to_string(),
			credential_configuration_id: "gdc-diploma".to_string(),
			batch_id: uuid::Uuid::nil().to_string(),
			format: "dc+sdjwt".to_string(),
			kid: "issuer-key-1".to_string(),
			usage: 0,
		};

		let core = credential.into_core().unwrap();
		assert_eq!(core.credential, b"the credential bytes".to_vec());
		assert_eq!(core.batch_id, uuid::Uuid::nil());
		assert_eq!(
			any_to_json(core.metadata[0].value.clone()),
			r#"{"name":"Diploma"}"#
		);
	}

	#[test]
	fn a_credential_with_a_garbage_batch_id_or_metadata_is_invalid_input() {
		let base = || PrivateDataCredentialInput {
			credential: Vec::new(),
			metadata: Vec::new(),
			issuer_identifier: String::new(),
			credential_configuration_id: String::new(),
			batch_id: uuid::Uuid::nil().to_string(),
			format: String::new(),
			kid: String::new(),
			usage: 0,
		};

		let bad_batch = PrivateDataCredentialInput {
			batch_id: "not-a-uuid".to_string(),
			..base()
		};
		assert_eq!(code(bad_batch.into_core().unwrap_err()), "invalid_input");

		let bad_metadata = PrivateDataCredentialInput {
			metadata: vec![PrivateDataMetadataInput {
				kind: "display".to_string(),
				value: "not json".to_string(),
			}],
			..base()
		};
		assert_eq!(code(bad_metadata.into_core().unwrap_err()), "invalid_input");
	}

	#[test]
	fn a_keypair_converts_to_the_document_form_and_refuses_garbage() {
		let keypair = PrivateDataKeypairInput {
			alg: "ES256".to_string(),
			did: "did:key:alice".to_string(),
			public_key: r#"{"kty":"EC","crv":"P-256"}"#.to_string(),
			private_key: r#"{"kty":"EC","crv":"P-256","d":"x"}"#.to_string(),
		};
		let core = keypair.into_core().unwrap();
		assert_eq!(core.alg, "ES256");
		// JSON object key order is not preserved through the document
		// (its maps are hash maps) — the JWK round-trips by value.
		assert_eq!(
			json_to_any(&any_to_json(core.public_key)).unwrap(),
			json_to_any(r#"{"kty":"EC","crv":"P-256"}"#).unwrap()
		);

		let bad = PrivateDataKeypairInput {
			public_key: "not json".to_string(),
			..PrivateDataKeypairInput {
				alg: String::new(),
				did: String::new(),
				public_key: String::new(),
				private_key: String::new(),
			}
		};
		assert_eq!(code(bad.into_core().unwrap_err()), "invalid_input");
	}

	#[test]
	fn a_presentation_converts_to_the_document_form() {
		let used = uuid::Uuid::nil().to_string();
		let presentation = PrivateDataPresentationInput {
			transaction_id: uuid::Uuid::nil().to_string(),
			timestamp: 1_700_000_000_000,
			data: b"the presentation bytes".to_vec(),
			audience: "did:web:verifier.example".to_string(),
			used_credential_ids: vec![used],
		};

		let core = presentation.into_core().unwrap();
		assert_eq!(core.transaction_id, uuid::Uuid::nil());
		assert_eq!(core.timestamp, 1_700_000_000_000);
		assert_eq!(core.data, b"the presentation bytes".to_vec());
		assert_eq!(core.used_credential_ids, vec![uuid::Uuid::nil()]);
	}

	#[test]
	fn a_presentation_with_a_malformed_id_is_invalid_input() {
		let base = || PrivateDataPresentationInput {
			transaction_id: uuid::Uuid::nil().to_string(),
			timestamp: 0,
			data: Vec::new(),
			audience: String::new(),
			used_credential_ids: vec![],
		};

		let bad_transaction = PrivateDataPresentationInput {
			transaction_id: "not-a-uuid".to_string(),
			..base()
		};
		assert_eq!(
			code(bad_transaction.into_core().unwrap_err()),
			"invalid_input"
		);

		let bad_used = PrivateDataPresentationInput {
			used_credential_ids: vec!["not-a-uuid".to_string()],
			..base()
		};
		assert_eq!(code(bad_used.into_core().unwrap_err()), "invalid_input");
	}

	#[test]
	fn settings_convert_from_their_host_parts() {
		let setting = setting_from_parts(
			"openid_refresh_token_max_age_seconds".into(),
			"3600".into(),
		)
		.unwrap();
		assert!(matches!(
			setting,
			CoreSetting::OpenidRefreshTokenMaxAgeSeconds(Some(3600))
		));

		let cleared = setting_from_parts(
			"openid_refresh_token_max_age_seconds".into(),
			"null".into(),
		)
		.unwrap();
		assert!(matches!(
			cleared,
			CoreSetting::OpenidRefreshTokenMaxAgeSeconds(None)
		));

		let other =
			setting_from_parts("engine.mode".into(), r#""local""#.into()).unwrap();
		assert!(matches!(
			&other,
			CoreSetting::Other(name, value)
				if name == "engine.mode" && *value == json_to_any(r#""local""#).unwrap()
		));

		assert_eq!(
			code(
				setting_from_parts(
					"openid_refresh_token_max_age_seconds".into(),
					"an hour".into()
				)
				.err()
				.expect("a bad max age is an error")
			),
			"invalid_input"
		);
		assert_eq!(
			code(
				setting_from_parts("engine.mode".into(), "not json".into())
					.err()
					.expect("bad JSON is an error")
			),
			"invalid_input"
		);
	}
}
