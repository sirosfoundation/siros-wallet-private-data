use siros_wallet_private_data::private_data::private_data::{
	Credential as CoreCredential, Keypair as CoreKeypair,
	Metadata as CoreMetadata, Presentation as CorePresentation, PrivateData,
	PrivateDataError, Setting as CoreSetting, Settings as CoreSettings,
	any_to_json, json_to_any,
};

use siros_wallet_private_data_crypto::RustCrypto;

use crate::errors::UniffiError;

impl From<PrivateDataError> for UniffiError {
	fn from(error: PrivateDataError) -> Self {
		// The error codes come from core's `CoreError` impl — the same
		// codes the web (wasm) wrapper throws.
		Self::from_core(error)
	}
}

impl From<std::sync::PoisonError<std::sync::MutexGuard<'_, PrivateData>>>
	for UniffiError
{
	fn from(
		_: std::sync::PoisonError<std::sync::MutexGuard<'_, PrivateData>>,
	) -> Self {
		Self::Failed {
			code: "internal".to_string(),
			message: "the private data store's lock was poisoned by a panicking call"
				.to_string(),
		}
	}
}

/// The wallet's private data: a CRDT document (Yrs) with versioned
/// sections — credentials, keypairs, presentations, settings, extensions.
///
/// The host owns this object's lifecycle: it creates or loads it from the
/// state it saved locally (or a snapshot from the backend), reads and writes
/// its sections, and sends the returned updates to its other sessions. The
/// `apply` of a remote update returns the names of the sections it changed
/// so the host knows what to read again.
///
/// Values that are structured in the document (a JWK, a metadata value, a
/// setting's value) cross this boundary as JSON text: the document's own
/// CBOR values are converted to JSON on read and parsed from JSON on write.
/// JSON object key order is not preserved across the document (its maps
/// are hash maps) — values round-trip by value, not by spelling.
#[derive(uniffi::Object)]
pub struct PrivateDataStore {
	inner: std::sync::Mutex<PrivateData>,
}

#[uniffi::export]
impl PrivateDataStore {
	/// A fresh, empty document — used once, when a wallet is first set up.
	#[uniffi::constructor]
	pub fn new() -> Result<Self, UniffiError> {
		Ok(Self {
			inner: std::sync::Mutex::new(PrivateData::new()),
		})
	}

	/// Loads the document from the state the host saved (or a snapshot from
	/// the backend).
	#[uniffi::constructor]
	pub fn load(state: Vec<u8>) -> Result<Self, UniffiError> {
		Ok(Self {
			inner: std::sync::Mutex::new(PrivateData::load(&state)?),
		})
	}

	/// The document's state, to store locally and to use as a snapshot for
	/// the backend.
	pub fn save(&self) -> Result<Vec<u8>, UniffiError> {
		Ok(self.inner.lock()?.save())
	}

	/// Applies a remote session's update. Returns the names of the sections
	/// that changed (e.g. "credentials.v1"), so the host knows what to read
	/// again.
	pub fn apply(&self, update: Vec<u8>) -> Result<Vec<String>, UniffiError> {
		Ok(self.inner.lock()?.apply(&update)?)
	}

	/// Whether this client knows every schema the document requires — a
	/// document from a newer client can be read but not written.
	pub fn can_write(&self) -> Result<bool, UniffiError> {
		Ok(self.inner.lock()?.can_write())
	}

	// ─── Credentials ────────────────────────────────────────────────────

	pub fn credentials(&self) -> Result<Vec<PrivateDataCredential>, UniffiError> {
		Ok(
			self
				.inner
				.lock()?
				.credentials()?
				.into_iter()
				.map(|(id, credential)| PrivateDataCredential::new(id, credential))
				.collect(),
		)
	}

	/// Adds a credential; the document assigns its id. Returns the id and the
	/// update to send to the host's other sessions.
	pub fn add_credential(
		&self,
		credential: PrivateDataCredential,
	) -> Result<PrivateDataCredentialAddition, UniffiError> {
		// Lock outside the async block: the poison error converts to the
		// uniffi error here, and the guard borrows into the future that
		// block_on completes on this thread (no Send bound needed).
		let credential = credential.into_core()?;
		let mut guard = self.inner.lock()?;
		let (id, update) =
			pollster::block_on(guard.add_credential(&RustCrypto, credential))?;
		Ok(PrivateDataCredentialAddition {
			id: id.to_string(),
			update,
		})
	}

	/// Records one use of a credential. Returns the update to send.
	pub fn record_credential_use(
		&self,
		id: String,
	) -> Result<Vec<u8>, UniffiError> {
		let id = parse_uuid(&id)?;
		Ok(self.inner.lock()?.record_credential_use(id)?)
	}

	/// Deletes a credential by id. Returns the update to send.
	pub fn delete_credential(&self, id: String) -> Result<Vec<u8>, UniffiError> {
		let id = parse_uuid(&id)?;
		Ok(self.inner.lock()?.delete_credential(id)?)
	}

	// ─── Keypairs ───────────────────────────────────────────────────────

	pub fn keypairs(&self) -> Result<Vec<PrivateDataKeypair>, UniffiError> {
		Ok(
			self
				.inner
				.lock()?
				.keypairs()?
				.into_iter()
				.map(|(kid, keypair)| PrivateDataKeypair::new(kid, keypair))
				.collect(),
		)
	}

	/// Adds a keypair under `kid`; an existing kid is refused. Returns the
	/// update to send.
	pub fn add_keypair(
		&self,
		kid: String,
		keypair: PrivateDataKeypair,
	) -> Result<Vec<u8>, UniffiError> {
		let keypair = keypair.into_core()?;
		Ok(self.inner.lock()?.add_keypair(&kid, keypair)?)
	}

	/// Deletes a keypair by kid. Returns the update to send.
	pub fn delete_keypair(&self, kid: String) -> Result<Vec<u8>, UniffiError> {
		Ok(self.inner.lock()?.delete_keypair(&kid)?)
	}

	// ─── Presentations ──────────────────────────────────────────────────

	pub fn presentations(
		&self,
	) -> Result<Vec<PrivateDataPresentation>, UniffiError> {
		Ok(
			self
				.inner
				.lock()?
				.presentations()?
				.into_iter()
				.map(|(id, presentation)| {
					PrivateDataPresentation::new(id, presentation)
				})
				.collect(),
		)
	}

	/// Deletes a presentation by id. Returns the update to send.
	pub fn delete_presentation(
		&self,
		id: String,
	) -> Result<Vec<u8>, UniffiError> {
		let id = parse_uuid(&id)?;
		Ok(self.inner.lock()?.delete_presentation(id)?)
	}

	/// Adds a presentation; the document assigns its id. Returns the id
	/// and the update to send to the host's other sessions.
	pub fn add_presentation(
		&self,
		presentation: PrivateDataPresentation,
	) -> Result<PrivateDataPresentationAddition, UniffiError> {
		// Lock outside the async block, as add_credential does: the guard
		// borrows into the future that block_on completes on this thread.
		let presentation = presentation.into_core()?;
		let mut guard = self.inner.lock()?;
		let (id, update) =
			pollster::block_on(guard.add_presentation(&RustCrypto, presentation))?;
		Ok(PrivateDataPresentationAddition {
			id: id.to_string(),
			update,
		})
	}

	// ─── Settings ───────────────────────────────────────────────────────

	pub fn settings(&self) -> Result<PrivateDataSettings, UniffiError> {
		Ok(self.inner.lock()?.settings()?.into())
	}

	/// Updates one setting. Returns the update to send.
	pub fn update_settings(
		&self,
		setting: PrivateDataSetting,
	) -> Result<Vec<u8>, UniffiError> {
		Ok(self.inner.lock()?.update_settings(setting.into_core()?)?)
	}

	// ─── Extensions ─────────────────────────────────────────────────────

	/// The extension namespace's entries (namespace, key → value).
	pub fn extension(
		&self,
		namespace: String,
	) -> Result<Vec<PrivateDataExtensionEntry>, UniffiError> {
		Ok(
			self
				.inner
				.lock()?
				.extension(&namespace)?
				.into_iter()
				.map(|(key, value)| PrivateDataExtensionEntry { key, value })
				.collect(),
		)
	}

	/// Sets one extension entry. Returns the update to send.
	pub fn set_extension(
		&self,
		namespace: String,
		key: String,
		value: String,
	) -> Result<Vec<u8>, UniffiError> {
		Ok(self.inner.lock()?.set_extension(&namespace, &key, &value)?)
	}
}

/// A credential as it crosses the boundary: the credential bytes, its
/// metadata entries, and the placement members. `id` is the document's
/// UUID for it.
#[derive(uniffi::Record)]
pub struct PrivateDataCredential {
	pub id: String,
	pub credential: Vec<u8>,
	pub metadata: Vec<PrivateDataMetadata>,
	pub issuer_identifier: String,
	pub credential_configuration_id: String,
	pub batch_id: String,
	pub format: String,
	pub kid: String,
	/// How many times this credential has been presented.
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

	/// The document's form of this host-supplied credential. Every value
	/// that has a document type (the batch id, the metadata values) is
	/// validated here: a malformed value is a typed `invalid_input`
	/// refusal, never a panic across the boundary.
	fn into_core(self) -> Result<CoreCredential, UniffiError> {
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
				.collect::<Result<Vec<_>, UniffiError>>()?,
			issuer_identifier: self.issuer_identifier,
			credential_configuration_id: self.credential_configuration_id,
			batch_id: parse_uuid(&self.batch_id)?,
			format: self.format,
			kid: self.kid,
			usage: self.usage,
		})
	}
}

/// The result of adding a credential: the assigned id and the update to
/// send to the host's other sessions.
#[derive(uniffi::Record)]
pub struct PrivateDataCredentialAddition {
	pub id: String,
	pub update: Vec<u8>,
}

/// The result of adding a presentation: the assigned id and the update to
/// send to the host's other sessions.
#[derive(uniffi::Record)]
pub struct PrivateDataPresentationAddition {
	pub id: String,
	pub update: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct PrivateDataMetadata {
	pub kind: String,
	/// The metadata's value, as JSON text.
	pub value: String,
}

/// A keypair as it crosses the boundary. The JWKs are JSON text.
#[derive(uniffi::Record)]
pub struct PrivateDataKeypair {
	pub kid: String,
	pub alg: String,
	pub did: String,
	/// The public JWK, as JSON text.
	pub public_key: String,
	/// The private JWK, as JSON text.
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

	/// The document's form of this host-supplied keypair. The JWKs must be
	/// JSON text: a malformed one is a typed `invalid_input` refusal.
	fn into_core(self) -> Result<CoreKeypair, UniffiError> {
		Ok(CoreKeypair {
			alg: self.alg,
			did: self.did,
			public_key: json_to_any(&self.public_key)?,
			private_key: json_to_any(&self.private_key)?,
		})
	}
}

/// A presentation as it crosses the boundary: the transaction's id, the
/// timestamp (epoch milliseconds), the presentation bytes, the audience,
/// and the ids of the credentials it used. `id` is the document's UUID
/// for it — empty when the host hands the record to `addPresentation`
/// (the document assigns a new one; the field is ignored on input).
#[derive(uniffi::Record)]
pub struct PrivateDataPresentation {
	pub id: String,
	pub transaction_id: String,
	/// Milliseconds since the Unix epoch.
	pub timestamp: i64,
	pub data: Vec<u8>,
	pub audience: String,
	pub used_credential_ids: Vec<String>,
}

impl PrivateDataPresentation {
	fn new(id: uuid::Uuid, presentation: CorePresentation) -> Self {
		Self {
			id: id.to_string(),
			transaction_id: presentation.transaction_id.to_string(),
			timestamp: presentation.timestamp,
			data: presentation.data,
			audience: presentation.audience,
			used_credential_ids: presentation
				.used_credential_ids
				.into_iter()
				.map(|id| id.to_string())
				.collect(),
		}
	}

	/// The document's form of this host-supplied presentation. Every value
	/// that has a document type (the transaction id, the used-credential
	/// ids) is validated here: a malformed value is the typed
	/// `invalid_input` refusal, never a panic across the boundary.
	fn into_core(self) -> Result<CorePresentation, UniffiError> {
		Ok(CorePresentation {
			transaction_id: parse_uuid(&self.transaction_id)?,
			timestamp: self.timestamp,
			data: self.data,
			audience: self.audience,
			used_credential_ids: self
				.used_credential_ids
				.iter()
				.map(|id| parse_uuid(id))
				.collect::<Result<Vec<_>, UniffiError>>()?,
		})
	}
}

#[derive(uniffi::Record)]
pub struct PrivateDataSettings {
	pub openid_refresh_token_max_age_seconds: Option<u32>,
	/// Any other setting, by name; the values are JSON text.
	pub other: Vec<PrivateDataSettingsEntry>,
}

#[derive(uniffi::Record)]
pub struct PrivateDataSettingsEntry {
	pub name: String,
	/// The setting's value, as JSON text.
	pub value: String,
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

/// One setting update: either the refresh-token max age, or a named
/// setting whose value is JSON text.
#[derive(uniffi::Record)]
pub struct PrivateDataSetting {
	pub name: String,
	/// The setting's value, as JSON text (the object form for `null`-able
	/// settings: `null` or a number).
	pub value: String,
}

impl PrivateDataSetting {
	/// The document's form of this host-supplied setting, through core's
	/// shared parse (both wrappers behave identically by construction):
	/// the value must be JSON text, and the known setting parses its own
	/// shape. A malformed value is a typed `invalid_input` refusal, never
	/// a panic across the boundary.
	fn into_core(self) -> Result<CoreSetting, UniffiError> {
		Ok(CoreSetting::from_parts(self.name, &self.value)?)
	}
}

#[derive(uniffi::Record)]
pub struct PrivateDataExtensionEntry {
	pub key: String,
	pub value: String,
}

fn parse_uuid(id: &str) -> Result<uuid::Uuid, UniffiError> {
	id.parse().map_err(|_| UniffiError::Failed {
		code: "invalid_input".to_string(),
		message: format!("'{id}' is not a document id (a UUID)"),
	})
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A credential with every field set, as a host would assemble one for
	/// `add_credential`.
	fn credential() -> PrivateDataCredential {
		PrivateDataCredential {
			id: String::new(),
			credential: b"the credential bytes".to_vec(),
			metadata: vec![PrivateDataMetadata {
				kind: "display".to_string(),
				value: r#"{"name":"Diploma"}"#.to_string(),
			}],
			issuer_identifier: "did:web:issuer.example".to_string(),
			credential_configuration_id: "gdc-diploma".to_string(),
			batch_id: uuid::Uuid::nil().to_string(),
			format: "dc+sdjwt".to_string(),
			kid: "issuer-key-1".to_string(),
			usage: 0,
		}
	}

	fn keypair() -> PrivateDataKeypair {
		PrivateDataKeypair {
			kid: String::new(),
			alg: "ES256".to_string(),
			did: "did:key:alice".to_string(),
			public_key: r#"{"kty":"EC","crv":"P-256"}"#.to_string(),
			private_key: r#"{"kty":"EC","crv":"P-256","d":"redacted"}"#.to_string(),
		}
	}

	fn error_code<T>(result: Result<T, UniffiError>) -> String {
		match result {
			Err(UniffiError::Failed { code, .. }) => code,
			Ok(_) => panic!("expected an error, got a success"),
		}
	}

	#[test]
	fn a_store_round_trips_through_save_and_load() {
		let store = PrivateDataStore::new().unwrap();
		let addition = store.add_credential(credential()).unwrap();
		store.add_keypair("key-1".to_string(), keypair()).unwrap();
		store
			.set_extension(
				"engine".to_string(),
				"mode".to_string(),
				"local".to_string(),
			)
			.unwrap();

		let state = store.save().unwrap();
		let loaded = PrivateDataStore::load(state).unwrap();

		let credentials = loaded.credentials().unwrap();
		assert_eq!(credentials.len(), 1);
		assert_eq!(credentials[0].id, addition.id);
		assert_eq!(credentials[0].credential, b"the credential bytes".to_vec());
		assert_eq!(credentials[0].metadata[0].kind, "display");
		assert_eq!(credentials[0].metadata[0].value, r#"{"name":"Diploma"}"#);

		let keypairs = loaded.keypairs().unwrap();
		assert_eq!(keypairs.len(), 1);
		assert_eq!(keypairs[0].kid, "key-1");
		// JSON object key order is not preserved through the document
		// (its maps are hash maps) — the JWK round-trips by value.
		assert_eq!(
			yrs::Any::from_json(&keypairs[0].public_key).unwrap(),
			yrs::Any::from_json(r#"{"kty":"EC","crv":"P-256"}"#).unwrap()
		);

		let extension = loaded.extension("engine".to_string()).unwrap();
		assert_eq!(extension.len(), 1);
		assert_eq!(extension[0].key, "mode");
		assert_eq!(extension[0].value, "local");

		assert!(loaded.can_write().unwrap());
	}

	#[test]
	fn an_update_applies_to_another_session_and_names_its_sections() {
		let alice = PrivateDataStore::new().unwrap();
		let bob = PrivateDataStore::new().unwrap();

		let addition = alice.add_credential(credential()).unwrap();
		let sections = bob.apply(addition.update).unwrap();

		assert_eq!(sections, vec!["credentials.v1".to_string()]);
		let credentials = bob.credentials().unwrap();
		assert_eq!(credentials.len(), 1);
		assert_eq!(credentials[0].id, addition.id);
	}

	#[test]
	fn credentials_are_added_listed_used_and_deleted() {
		let store = PrivateDataStore::new().unwrap();
		let addition = store.add_credential(credential()).unwrap();

		let listed = store.credentials().unwrap();
		assert_eq!(listed.len(), 1);
		assert_eq!(listed[0].id, addition.id);
		assert_eq!(listed[0].usage, 0);

		store.record_credential_use(addition.id.clone()).unwrap();
		assert_eq!(store.credentials().unwrap()[0].usage, 1);

		store.delete_credential(addition.id).unwrap();
		assert!(store.credentials().unwrap().is_empty());
	}

	#[test]
	fn recording_a_use_of_an_unknown_credential_is_not_found() {
		let store = PrivateDataStore::new().unwrap();
		assert_eq!(
			error_code(store.record_credential_use(uuid::Uuid::nil().to_string())),
			"not_found"
		);
	}

	#[test]
	fn a_credential_whose_usage_log_exceeds_the_cap_is_invalid_input() {
		// PR #3's review round 3: the web's numeric guard made the value
		// type-valid, but a type-valid u32::MAX is still an allocation
		// bomb on core's side (the log materializes one bool per
		// recorded presentation) — core caps it, the typed refusal.
		let mut over = credential();
		over.usage = u32::MAX;

		assert_eq!(
			error_code(
				PrivateDataStore::new()
					.unwrap()
					.add_credential(over)
					.map(|_| ())
			),
			"invalid_input"
		);
	}

	#[test]
	fn a_credential_with_a_malformed_batch_id_is_invalid_input() {
		let mut bad = credential();
		bad.batch_id = "not-a-uuid".to_string();

		assert_eq!(
			error_code(PrivateDataStore::new().unwrap().add_credential(bad)),
			"invalid_input"
		);
	}

	#[test]
	fn a_credential_with_malformed_metadata_json_is_invalid_input() {
		let mut bad = credential();
		bad.metadata = vec![PrivateDataMetadata {
			kind: "display".to_string(),
			value: "not json".to_string(),
		}];

		assert_eq!(
			error_code(PrivateDataStore::new().unwrap().add_credential(bad)),
			"invalid_input"
		);
	}

	#[test]
	fn keypairs_are_added_refused_when_repeated_and_deleted() {
		let store = PrivateDataStore::new().unwrap();
		store.add_keypair("key-1".to_string(), keypair()).unwrap();

		assert_eq!(
			error_code(store.add_keypair("key-1".to_string(), keypair())),
			"already_exists"
		);

		let listed = store.keypairs().unwrap();
		assert_eq!(listed.len(), 1);
		assert_eq!(listed[0].kid, "key-1");
		assert_eq!(listed[0].alg, "ES256");

		store.delete_keypair("key-1".to_string()).unwrap();
		assert!(store.keypairs().unwrap().is_empty());
	}

	#[test]
	fn a_keypair_with_malformed_jwk_json_is_invalid_input() {
		let mut bad = keypair();
		bad.public_key = "not json".to_string();

		assert_eq!(
			error_code(
				PrivateDataStore::new()
					.unwrap()
					.add_keypair("key-1".to_string(), bad)
			),
			"invalid_input"
		);
	}

	#[test]
	fn settings_update_and_read_back() {
		let store = PrivateDataStore::new().unwrap();

		store
			.update_settings(PrivateDataSetting {
				name: "openid_refresh_token_max_age_seconds".to_string(),
				value: "3600".to_string(),
			})
			.unwrap();
		assert_eq!(
			store
				.settings()
				.unwrap()
				.openid_refresh_token_max_age_seconds,
			Some(3600)
		);

		// `null` clears it.
		store
			.update_settings(PrivateDataSetting {
				name: "openid_refresh_token_max_age_seconds".to_string(),
				value: "null".to_string(),
			})
			.unwrap();
		assert_eq!(
			store
				.settings()
				.unwrap()
				.openid_refresh_token_max_age_seconds,
			None
		);

		// Any other setting is stored by name.
		store
			.update_settings(PrivateDataSetting {
				name: "engine.mode".to_string(),
				value: r#""local""#.to_string(),
			})
			.unwrap();
		let settings = store.settings().unwrap();
		assert_eq!(settings.other.len(), 1);
		assert_eq!(settings.other[0].name, "engine.mode");
		assert_eq!(settings.other[0].value, r#""local""#);
	}

	#[test]
	fn a_refresh_token_max_age_that_is_not_a_number_is_invalid_input() {
		let store = PrivateDataStore::new().unwrap();
		assert_eq!(
			error_code(store.update_settings(PrivateDataSetting {
				name: "openid_refresh_token_max_age_seconds".to_string(),
				value: "an hour".to_string(),
			})),
			"invalid_input"
		);
	}

	#[test]
	fn extensions_set_and_read_back() {
		let store = PrivateDataStore::new().unwrap();

		store
			.set_extension(
				"engine".to_string(),
				"mode".to_string(),
				"local".to_string(),
			)
			.unwrap();
		store
			.set_extension(
				"engine".to_string(),
				"url".to_string(),
				"https://x".to_string(),
			)
			.unwrap();

		let extension = store.extension("engine".to_string()).unwrap();
		assert_eq!(extension.len(), 2);
		assert_eq!(extension[0].key, "mode");
		assert_eq!(extension[0].value, "local");
		assert_eq!(extension[1].key, "url");
		assert_eq!(extension[1].value, "https://x");

		// An unknown namespace reads as empty, never as an error.
		assert!(store.extension("nope".to_string()).unwrap().is_empty());
	}

	#[test]
	fn an_empty_document_has_no_presentations_and_garbage_cannot_be_applied() {
		let store = PrivateDataStore::new().unwrap();
		assert!(store.presentations().unwrap().is_empty());
		assert_eq!(
			error_code(store.apply(b"not an update".to_vec())),
			"document"
		);
	}

	#[test]
	fn presentations_are_added_listed_and_deleted() {
		let store = PrivateDataStore::new().unwrap();
		let used = uuid::Uuid::nil().to_string();
		let addition = store
			.add_presentation(PrivateDataPresentation {
				id: String::new(),
				transaction_id: uuid::Uuid::nil().to_string(),
				timestamp: 1_700_000_000_000,
				data: b"the presentation bytes".to_vec(),
				audience: "did:web:verifier.example".to_string(),
				used_credential_ids: vec![used.clone()],
			})
			.unwrap();

		let listed = store.presentations().unwrap();
		assert_eq!(listed.len(), 1);
		assert_eq!(listed[0].id, addition.id);
		assert_eq!(listed[0].transaction_id, uuid::Uuid::nil().to_string());
		assert_eq!(listed[0].timestamp, 1_700_000_000_000);
		assert_eq!(listed[0].data, b"the presentation bytes".to_vec());
		assert_eq!(listed[0].audience, "did:web:verifier.example");
		assert_eq!(listed[0].used_credential_ids, vec![used]);

		// A second session applies the addition and sees the same history.
		let bob = PrivateDataStore::new().unwrap();
		let sections = bob.apply(addition.update).unwrap();
		assert_eq!(sections, vec!["presentations.v1".to_string()]);
		assert_eq!(bob.presentations().unwrap()[0].id, addition.id);

		store.delete_presentation(addition.id).unwrap();
		assert!(store.presentations().unwrap().is_empty());
	}

	#[test]
	fn a_presentation_with_a_malformed_id_is_invalid_input() {
		let bad_transaction = PrivateDataPresentation {
			id: String::new(),
			transaction_id: "not-a-uuid".to_string(),
			timestamp: 0,
			data: Vec::new(),
			audience: String::new(),
			used_credential_ids: vec![],
		};
		assert_eq!(
			error_code(
				PrivateDataStore::new()
					.unwrap()
					.add_presentation(bad_transaction)
			),
			"invalid_input"
		);

		let bad_used = PrivateDataPresentation {
			id: String::new(),
			transaction_id: uuid::Uuid::nil().to_string(),
			timestamp: 0,
			data: Vec::new(),
			audience: String::new(),
			used_credential_ids: vec!["not-a-uuid".to_string()],
		};
		assert_eq!(
			error_code(PrivateDataStore::new().unwrap().add_presentation(bad_used)),
			"invalid_input"
		);
	}

	#[test]
	fn a_document_id_that_is_not_a_uuid_is_invalid_input() {
		let store = PrivateDataStore::new().unwrap();
		assert_eq!(
			error_code(store.delete_credential("not-a-uuid".to_string())),
			"invalid_input"
		);
	}
}
