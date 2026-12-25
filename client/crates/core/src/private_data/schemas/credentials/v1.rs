use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::private_data::schemas::{Kind, Section};

pub struct Credentials;

impl Section for Credentials {
	const NAME: &'static str = "credentials.v1";
	// The usage log: one `true` per presentation, unioned across
	// sessions by the append-only merge — never truncated by a writer
	// that has seen fewer uses.
	const APPEND_ONLY: &[&str] = &["usage"];
	const KIND: Kind = Kind::Collection;
	type Value = BTreeMap<Uuid, CredentialSchema>;
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialSchema {
	#[serde(with = "serde_bytes")]
	pub credential: Vec<u8>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub metadata: Option<Vec<Metadata>>, // absent, or at least one entry.
	pub issuer_identifier: String,
	pub credential_configuration_id: String,
	pub batch_id: Uuid,
	pub format: String,
	pub kid: String,
	#[serde(default)]
	pub usage: Vec<bool>, // one `true` per presentation; the count is the length.
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Metadata {
	#[serde(rename = "type")]
	pub kind: String,
	pub value: yrs::Any,
}
