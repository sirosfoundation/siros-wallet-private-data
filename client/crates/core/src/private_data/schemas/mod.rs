use serde::{Serialize, de::DeserializeOwned};

pub mod credentials;
pub mod extensions;
pub mod keypairs;
pub mod presentations;
pub mod settings;

/// A section of the document, e.g. all credentials, or the settings.
///
/// `Document::get` reads a whole section as `Value`, and `Document::update`
/// writes back only what changed in it.
pub trait Section {
	const NAME: &'static str;
	const KIND: Kind;
	type Value: Serialize + DeserializeOwned;
}

pub enum Kind {
	/// Many entries, each under its own id. `Value` is a map of id → entry.
	/// Each entry is stored as a Yrs map with one key per field, and fields
	/// that are lists become Yrs lists.
	Collection,
	/// Exactly one entry, stored as one key per field.
	Singleton,
}

/// Every schema this client knows, for `Document::can_write`.
pub const KNOWN: &[&str] = &[
	credentials::v1::Credentials::NAME,
	keypairs::v1::Keypairs::NAME,
	presentations::v1::Presentations::NAME,
	settings::v1::Settings::NAME,
	extensions::v1::Extensions::NAME,
];
