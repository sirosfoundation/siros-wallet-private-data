//! ============================================================================
//! Author notes:
//!
//! PRIVATE DATA
//! --------------
//!
//! This is the main event of this library really, the wallet Private Data
//! handing.
//! Private Data refers to user data, which is kept private (encrypted).
//! While the trusted passkey chain and session permits manage access
//! to the data, here we focus on managing the data itself.
//!
//! Since a single user can have multiple sessions active, we need to keep the
//! state consistent and easy to sync. We use a CRDT library, Yrs, for this.
//!
//! This file exposes the "public" core API for managing data, which essentially
//! looks like a bunch of CRUD operations for the different data types.
//!
//! ============================================================================
use std::collections::BTreeMap;

use uuid::Uuid;

use crate::{
	deps::crypto::{Crypto, CryptoError},
	private_data::{
		document::Document,
		schemas::{
			self, credentials, extensions, keypairs, presentations, settings,
		},
	},
};

// The document error is part of this module's public error surface: the
// wrappers see it through `PrivateDataError::Document` and its code.
pub use crate::private_data::document::DocumentError;

pub struct PrivateData {
	document: Document,
}

impl PrivateData {
	pub fn new() -> Self {
		Self {
			document: Document::new(),
		}
	}

	pub fn load(state: &[u8]) -> Result<Self> {
		let document = Document::load(state)?;

		Ok(Self { document })
	}

	pub fn save(&self) -> Vec<u8> {
		self.document.save()
	}

	/// Returns the names of the sections the update changed, e.g.
	/// `credentials.v1`, so the wrappers can tell the app what to read again.
	pub fn apply(&mut self, update: &[u8]) -> Result<Vec<String>> {
		Ok(self.document.apply(update)?)
	}

	/// Whether this client knows every schema the document requires.
	pub fn can_write(&self) -> bool {
		self.document.can_write(schemas::KNOWN)
	}

	// =========================================================================
	// Credentials
	// =========================================================================

	pub fn credentials(&self) -> Result<BTreeMap<Uuid, Credential>> {
		let stored = self.document.get::<credentials::v1::Credentials>()?;

		Ok(
			stored
				.into_iter()
				.map(|(id, credential)| (id, credential.into()))
				.collect(),
		)
	}

	pub async fn add_credential<C: Crypto>(
		&mut self,
		crypto: &C,
		credential: Credential,
	) -> Result<(Uuid, Vec<u8>)> {
		self.check_can_write()?;

		// Before the document materializes the usage log — the typed
		// refusal, never the allocation.
		if credential.usage > MAX_RECORDED_PRESENTATIONS {
			return Err(PrivateDataError::InvalidInput(
				"usage exceeds the maximum recorded presentations",
			));
		}

		let id = crypto.random_uuid().await?;

		let update =
			self
				.document
				.update::<credentials::v1::Credentials>(|credentials| {
					credentials.insert(id, credential.into());
				})?;

		Ok((id, update))
	}

	pub fn record_credential_use(&mut self, id: Uuid) -> Result<Vec<u8>> {
		self.check_can_write()?;

		if !self.credentials()?.contains_key(&id) {
			return Err(PrivateDataError::NotFound);
		}

		let update =
			self
				.document
				.update::<credentials::v1::Credentials>(|credentials| {
					if let Some(cred) = credentials.get_mut(&id) {
						cred.usage.push(true);
					}
				})?;

		Ok(update)
	}

	pub fn delete_credential(&mut self, id: Uuid) -> Result<Vec<u8>> {
		self.check_can_write()?;

		let update =
			self
				.document
				.update::<credentials::v1::Credentials>(|credentials| {
					credentials.remove(&id);
				})?;

		Ok(update)
	}

	// =========================================================================
	// Keypairs
	// =========================================================================

	pub fn keypairs(&self) -> Result<BTreeMap<String, Keypair>> {
		let stored = self.document.get::<keypairs::v1::Keypairs>()?;

		Ok(
			stored
				.into_iter()
				.map(|(kid, keypair)| (kid, keypair.into()))
				.collect(),
		)
	}

	pub fn add_keypair(
		&mut self,
		kid: &str,
		keypair: Keypair,
	) -> Result<Vec<u8>> {
		self.check_can_write()?;

		if self.keypairs()?.contains_key(kid) {
			return Err(PrivateDataError::AlreadyExists);
		}

		let update =
			self.document.update::<keypairs::v1::Keypairs>(|keypairs| {
				keypairs.insert(kid.to_string(), keypair.into());
			})?;

		Ok(update)
	}

	pub fn delete_keypair(&mut self, kid: &str) -> Result<Vec<u8>> {
		self.check_can_write()?;

		let update =
			self.document.update::<keypairs::v1::Keypairs>(|keypairs| {
				keypairs.remove(kid);
			})?;

		Ok(update)
	}

	// =========================================================================
	// Presentations
	// =========================================================================

	pub fn presentations(&self) -> Result<BTreeMap<Uuid, Presentation>> {
		let stored = self.document.get::<presentations::v1::Presentations>()?;

		Ok(
			stored
				.into_iter()
				.map(|(id, presentations)| (id, presentations.into()))
				.collect(),
		)
	}

	pub async fn add_presentation<C: Crypto>(
		&mut self,
		crypto: &C,
		presentation: Presentation,
	) -> Result<(Uuid, Vec<u8>)> {
		self.check_can_write()?;

		let id = crypto.random_uuid().await?;

		let update = self.document.update::<presentations::v1::Presentations>(
			|presentations| {
				presentations.insert(id, presentation.into());
			},
		)?;

		Ok((id, update))
	}

	pub fn delete_presentation(&mut self, id: Uuid) -> Result<Vec<u8>> {
		self.check_can_write()?;

		let update = self.document.update::<presentations::v1::Presentations>(
			|presentations| {
				presentations.remove(&id);
			},
		)?;

		Ok(update)
	}

	// =========================================================================
	// Settings
	// =========================================================================

	pub fn settings(&self) -> Result<Settings> {
		let stored = self.document.get::<settings::v1::Settings>()?;

		Ok(stored.into())
	}

	pub fn update_settings(&mut self, setting: Setting) -> Result<Vec<u8>> {
		self.check_can_write()?;

		if let Setting::Other(name, _) = &setting
			&& settings::v1::KNOWN_SETTINGS.contains(&name.as_str())
		{
			return Err(PrivateDataError::KnownSetting(name.clone()));
		}

		let update = self.document.update::<settings::v1::Settings>(
			|settings| match setting {
				Setting::OpenidRefreshTokenMaxAgeSeconds(value) => {
					settings.openid_refresh_token_max_age_seconds = value;
				}
				Setting::Other(name, value) => {
					settings.other.insert(name, value);
				}
			},
		)?;

		Ok(update)
	}

	// =========================================================================
	// Extensions
	// =========================================================================

	pub fn extension(&self, namespace: &str) -> Result<BTreeMap<String, String>> {
		let stored = self.document.get::<extensions::v1::Extensions>()?;

		Ok(stored.get(namespace).cloned().unwrap_or_default())
	}

	pub fn set_extension(
		&mut self,
		namespace: &str,
		key: &str,
		value: &str,
	) -> Result<Vec<u8>> {
		self.check_can_write()?;

		let update =
			self
				.document
				.update::<extensions::v1::Extensions>(|extension| {
					extension
						.entry(namespace.to_string())
						.or_default()
						.insert(key.to_string(), value.to_string());
				})?;

		Ok(update)
	}

	fn check_can_write(&self) -> Result<()> {
		if !self.can_write() {
			return Err(PrivateDataError::UpdateRequired);
		}

		Ok(())
	}
}

impl Default for PrivateData {
	fn default() -> Self {
		Self::new()
	}
}

#[derive(Debug, Clone, PartialEq)]
pub struct Credential {
	pub credential: Vec<u8>,
	pub metadata: Vec<Metadata>,
	pub issuer_identifier: String,
	pub credential_configuration_id: String,
	pub batch_id: Uuid,
	pub format: String,
	pub kid: String,
	/// How many times this credential has been presented.
	pub usage: u32,
}

/// The most presentations one credential's usage log may record at an add.
/// The log materializes one `bool` per recorded presentation — a
/// `Vec<bool>` of exactly this length — so an unchecked count is an
/// allocation bomb: a type-valid `u32::MAX` asks for four gigabytes
/// before anything else could run. A million recorded presentations of
/// one credential is far beyond any real credential's lifetime (PR #3's
/// review).
pub const MAX_RECORDED_PRESENTATIONS: u32 = 1_000_000;

impl From<credentials::v1::CredentialSchema> for Credential {
	fn from(stored: credentials::v1::CredentialSchema) -> Self {
		Self {
			credential: stored.credential,
			metadata: stored
				.metadata
				.unwrap_or_default()
				.into_iter()
				.map(|m| Metadata {
					kind: m.kind,
					value: m.value,
				})
				.collect(),
			issuer_identifier: stored.issuer_identifier,
			credential_configuration_id: stored.credential_configuration_id,
			batch_id: stored.batch_id,
			format: stored.format,
			kid: stored.kid,
			usage: stored.usage.len() as u32,
		}
	}
}

impl From<Credential> for credentials::v1::CredentialSchema {
	fn from(credential: Credential) -> Self {
		let metadata = if credential.metadata.is_empty() {
			None
		} else {
			Some(
				credential
					.metadata
					.into_iter()
					.map(|m| credentials::v1::Metadata {
						kind: m.kind,
						value: m.value,
					})
					.collect(),
			)
		};

		Self {
			credential: credential.credential,
			metadata,
			issuer_identifier: credential.issuer_identifier,
			credential_configuration_id: credential.credential_configuration_id,
			batch_id: credential.batch_id,
			format: credential.format,
			kid: credential.kid,
			usage: vec![true; credential.usage as usize],
		}
	}
}

#[derive(Debug, Clone, PartialEq)]
pub struct Metadata {
	pub kind: String,
	pub value: yrs::Any,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Keypair {
	pub alg: String,
	pub did: String,
	pub public_key: yrs::Any,  // JWK
	pub private_key: yrs::Any, // JWK
}

impl From<keypairs::v1::KeypairSchema> for Keypair {
	fn from(stored: keypairs::v1::KeypairSchema) -> Self {
		Self {
			alg: stored.alg,
			did: stored.did,
			public_key: stored.public_key,
			private_key: stored.private_key,
		}
	}
}

impl From<Keypair> for keypairs::v1::KeypairSchema {
	fn from(keypair: Keypair) -> Self {
		Self {
			alg: keypair.alg,
			did: keypair.did,
			public_key: keypair.public_key,
			private_key: keypair.private_key,
		}
	}
}

#[derive(Debug, Clone, PartialEq)]
pub struct Presentation {
	pub transaction_id: Uuid,
	pub timestamp: i64, // milliseconds since the Unix epoch.
	pub data: Vec<u8>,
	pub audience: String,
	pub used_credential_ids: Vec<Uuid>,
}

impl From<presentations::v1::PresentationSchema> for Presentation {
	fn from(stored: presentations::v1::PresentationSchema) -> Self {
		Self {
			transaction_id: stored.transaction_id,
			timestamp: stored.timestamp,
			data: stored.data,
			audience: stored.audience,
			used_credential_ids: stored.used_credential_ids,
		}
	}
}

impl From<Presentation> for presentations::v1::PresentationSchema {
	fn from(presentation: Presentation) -> Self {
		Self {
			transaction_id: presentation.transaction_id,
			timestamp: presentation.timestamp,
			data: presentation.data,
			audience: presentation.audience,
			used_credential_ids: presentation.used_credential_ids,
		}
	}
}

#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
	pub openid_refresh_token_max_age_seconds: Option<u32>,
	pub other: BTreeMap<String, yrs::Any>, // any other setting, by name.
}

impl From<settings::v1::SettingsSchema> for Settings {
	fn from(stored: settings::v1::SettingsSchema) -> Self {
		Self {
			openid_refresh_token_max_age_seconds: stored
				.openid_refresh_token_max_age_seconds,
			other: stored.other,
		}
	}
}

pub enum Setting {
	OpenidRefreshTokenMaxAgeSeconds(Option<u32>),
	Other(String, yrs::Any),
}

impl Setting {
	/// One setting update from its host-supplied parts — the parse both
	/// FFI wrappers share, so their behavior is identical by construction:
	/// the setting's name, and its value as JSON text. The known setting
	/// parses its own shape (JSON `null` — whitespace around the token is
	/// JSON — or a JSON number that is a whole `u32`); any other name is
	/// stored as the parsed document value.
	pub fn from_parts(name: String, json_text: &str) -> Result<Self> {
		if name == settings::v1::OPENID_REFRESH_TOKEN_MAX_AGE_SECONDS {
			return match json_to_any(json_text)? {
				yrs::Any::Null => Ok(Self::OpenidRefreshTokenMaxAgeSeconds(None)),
				yrs::Any::Number(number) => {
					let seconds = number
						.as_i64()
						.filter(|seconds| (0..=u32::MAX as i64).contains(seconds))
						.ok_or(PrivateDataError::InvalidInput(
							"the max age must be a whole number that fits a u32",
						))?;
					Ok(Self::OpenidRefreshTokenMaxAgeSeconds(Some(seconds as u32)))
				}
				_ => Err(PrivateDataError::InvalidInput(
					"the max age must be JSON null or a number",
				)),
			};
		}
		Ok(Self::Other(name, json_to_any(json_text)?))
	}
}

type Result<T> = std::result::Result<T, PrivateDataError>;

// ─── The JSON-text bridge ─────────────────────────────────────────────

/// Converts a document value (a JWK, a metadata value, a setting's value)
/// to JSON text — the representation the FFI wrappers (uniffi and wasm)
/// hand to their hosts. `Any::to_json` serializes every variant — string,
/// number, buffer (base64), nested maps and arrays — through one path.
/// JSON object key order is not preserved (the document's maps are hash
/// maps): values round-trip by value, not by spelling.
pub fn any_to_json(value: yrs::Any) -> String {
	let mut buf = String::new();
	value.to_json(&mut buf);
	buf
}

/// The reverse of [any_to_json]: a host's JSON text as a document value.
/// A malformed value is `InvalidInput` — the wrappers' parse of host text.
pub fn json_to_any(json: &str) -> Result<yrs::Any> {
	yrs::Any::from_json(json)
		.map_err(|_| PrivateDataError::InvalidInput("the value is not JSON"))
}

#[derive(Debug, thiserror::Error)]
pub enum PrivateDataError {
	/// the document can't be read or written
	#[error(transparent)]
	Document(#[from] DocumentError),
	/// the platform's crypto failed, e.g. when making a new id
	#[error(transparent)]
	Crypto(#[from] CryptoError),
	/// an entry with this id already exists; entries are written once
	#[error("already exists")]
	AlreadyExists,
	/// can't write, update required
	#[error("update required")]
	UpdateRequired,
	/// there's no entry with this id
	#[error("not found")]
	NotFound,
	/// `Setting::Other` named a setting that has its own variant
	#[error("{0} has its own setting")]
	KnownSetting(String),
	/// a host-supplied value doesn't have the type the document needs —
	/// the FFI wrappers' parse of host text (a UUID, a JSON value, a
	/// number) failed. Core itself never returns this: a Rust host
	/// passes typed values. It exists for the `CoreError` contract the
	/// wrappers rely on to make their errors.
	#[error("invalid input: {0}")]
	InvalidInput(&'static str),
	/// a failure with no document meaning. Core itself never returns
	/// this; it is the `CoreError` contract's constructor.
	#[error("internal: {0}")]
	Internal(String),
}
