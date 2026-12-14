use serde::{Deserialize, Serialize};

use crate::schemas::Collection;

pub struct Keypairs;

impl Collection for Keypairs {
	const NAME: &'static str = "keypairs.v1";
	type Id = String; // kid
	type Entry = KeypairSchema;
}

#[derive(Serialize, Deserialize)]
pub struct KeypairSchema {
	pub alg: String,
	pub did: String,
	#[serde(rename = "pub")]
	pub public_key: yrs::Any, // JWK
	#[serde(rename = "priv")]
	pub private_key: yrs::Any, // JWK
}
