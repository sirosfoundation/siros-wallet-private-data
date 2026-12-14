use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::schemas::Collection;

pub struct Presentations;

impl Collection for Presentations {
	const NAME: &'static str = "presentations.v1";
	type Id = Uuid;
	type Entry = PresentationSchema;
}

#[derive(Serialize, Deserialize)]
pub struct PresentationSchema {
	pub transaction_id: Uuid,
	pub timestamp: i64, // milliseconds since the Unix epoch.
	#[serde(with = "serde_bytes")]
	pub data: Vec<u8>,
	pub audience: String,
	pub used_credential_ids: Vec<Uuid>,
}
