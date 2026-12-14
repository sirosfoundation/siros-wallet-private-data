use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::schemas::Singleton;

pub struct Settings;

impl Singleton for Settings {
	const NAME: &'static str = "settings.v1";
	type Entry = SettingsSchema;
}

#[derive(Serialize, Deserialize)]
pub struct SettingsSchema {
	#[serde(default)]
	pub openid_refresh_token_max_age_seconds: Option<u32>,
	#[serde(flatten)]
	pub other: BTreeMap<String, yrs::Any>, // any other setting, by name.
}
