use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::private_data::schemas::{Kind, Section};

pub struct Settings;

impl Section for Settings {
	const NAME: &'static str = "settings.v1";
	const KIND: Kind = Kind::Singleton;
	type Value = SettingsSchema;
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct SettingsSchema {
	#[serde(default)]
	pub openid_refresh_token_max_age_seconds: Option<u32>,
	#[serde(flatten)]
	pub other: BTreeMap<String, yrs::Any>, // any other setting, by name.
}

/// Settings with their own field in `SettingsSchema`. These names can't be
/// used in `other`, or they'd clash with the field when stored.
pub const KNOWN_SETTINGS: &[&str] = &[OPENID_REFRESH_TOKEN_MAX_AGE_SECONDS];

/// The one setting with its own typed variant in core's [Setting]:
/// the seconds one successful `device_credential` authentication unlocks
/// the key for (`null` clears it). The wrappers parse settings through
/// [Setting::from_parts], which knows this name.
pub const OPENID_REFRESH_TOKEN_MAX_AGE_SECONDS: &str =
	"openid_refresh_token_max_age_seconds";
