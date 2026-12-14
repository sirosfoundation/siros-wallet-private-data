use std::collections::BTreeMap;

use crate::private_data::schemas::{Kind, Section};

pub struct Extensions;

impl Section for Extensions {
	const NAME: &'static str = "extensions.v1";
	const KIND: Kind = Kind::Collection;
	type Value = BTreeMap<String, BTreeMap<String, String>>;
}
