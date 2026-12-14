use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::private_data::schemas::{Kind, Section};

pub struct Presentations;

impl Section for Presentations {
	const NAME: &'static str = "presentations.v1";
	const KIND: Kind = Kind::Collection;
	type Value = BTreeMap<Uuid, PresentationSchema>;
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct PresentationSchema {
	pub transaction_id: Uuid,
	pub timestamp: i64, // milliseconds since the Unix epoch.
	#[serde(with = "serde_bytes")]
	pub data: Vec<u8>,
	pub audience: String,
	pub used_credential_ids: Vec<Uuid>,
}
