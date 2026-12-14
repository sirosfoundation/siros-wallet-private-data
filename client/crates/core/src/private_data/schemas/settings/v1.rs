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
pub const KNOWN_SETTINGS: &[&str] = &["openid_refresh_token_max_age_seconds"];
