use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::private_data::schemas::{Kind, Section};

pub struct Keypairs;

impl Section for Keypairs {
	const NAME: &'static str = "keypairs.v1";
	const KIND: Kind = Kind::Collection;
	type Value = BTreeMap<String, KeypairSchema>; // by kid
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct KeypairSchema {
	pub alg: String,
	pub did: String,
	#[serde(rename = "pub")]
	pub public_key: yrs::Any, // JWK
	#[serde(rename = "priv")]
	pub private_key: yrs::Any, // JWK
}
