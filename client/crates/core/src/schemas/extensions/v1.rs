use std::collections::BTreeMap;

use crate::schemas::Collection;

pub struct Extensions;

impl Collection for Extensions {
	const NAME: &'static str = "extensions.v1";
	type Id = String; // namespace
	type Entry = BTreeMap<String, String>;
}
