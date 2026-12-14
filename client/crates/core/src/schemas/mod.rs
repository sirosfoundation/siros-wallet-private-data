use std::{fmt::Display, str::FromStr};

use serde::{Serialize, de::DeserializeOwned};

pub mod credentials;
pub mod extensions;
pub mod keypairs;
pub mod presentations;
pub mod settings;

/// A section that holds many entries, each under its own id.
///
/// Each entry is stored as a Yrs map with one key per field.
/// Fields that are lists become Yrs lists.
pub trait Collection {
	const NAME: &'static str;
	type Id: Display + FromStr;
	type Entry: Serialize + DeserializeOwned;
}

/// A section that holds exactly one entry, stored like a collection's entry.
pub trait Singleton {
	const NAME: &'static str;
	type Entry: Serialize + DeserializeOwned;
}
