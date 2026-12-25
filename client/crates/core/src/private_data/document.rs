use std::collections::HashMap;

use yrs::types::ToJson;
use yrs::updates::decoder::Decode;
use yrs::{
	Any, Array, ArrayPrelim, Map, MapPrelim, MapRef, Out, ReadTxn, StateVector,
	Transact, TransactionMut, Update,
};

use crate::private_data::schemas::{Kind, Section};

pub struct Document {
	doc: yrs::Doc,
}

impl Document {
	/// Used once, when a wallet is first set up and there's no saved state
	/// yet.
	pub fn new() -> Self {
		Self {
			doc: yrs::Doc::new(),
		}
	}

	/// Used when the app starts, with the state it saved locally, or with a
	/// snapshot from the backend.
	pub fn load(state: &[u8]) -> Result<Self> {
		let doc = yrs::Doc::new();

		let update = Update::decode_v1(state)?;

		doc.transact_mut().apply_update(update)?;

		Ok(Self { doc })
	}

	/// Used to store it locally after a change, and to build a snapshot for
	/// the backend.
	pub fn save(&self) -> Vec<u8> {
		let txn = self.doc.transact();

		txn.encode_state_as_update_v1(&StateVector::default())
	}

	/// Used when a bundle arrives from the backend and has been decrypted.
	/// Returns the names of the sections it changed, so the app knows what to
	/// read again.
	pub fn apply(&mut self, update: &[u8]) -> Result<Vec<String>> {
		let update = Update::decode_v1(update)?;

		let before = self.sections();
		self.doc.transact_mut().apply_update(update)?;
		let after = self.sections();

		Ok(
			after
				.into_iter()
				.filter(|(name, value)| before.get(name) != Some(value))
				.map(|(name, _)| name)
				.collect(),
		)
	}

	/// Used whenever `PrivateData` reads anything, e.g. to show all
	/// credentials, or to read the settings.
	pub fn get<S: Section>(&self) -> Result<S::Value> {
		let section_map = self.doc.get_or_insert_map(S::NAME);

		let txn = self.doc.transact();

		let value = section_map.to_json(&txn);

		Ok(yrs::encoding::serde::from_any(&value)?)
	}

	/// Used whenever `PrivateData` changes anything, e.g. adding an issued
	/// credential, recording a use or changing a setting. `change` gets the
	/// current section; only what it changed is written, all in one
	/// transaction, and the update to send to other devices is returned.
	pub fn update<S: Section>(
		&mut self,
		change: impl FnOnce(&mut S::Value),
	) -> Result<Vec<u8>> {
		let current_map = self.doc.get_or_insert_map(S::NAME);

		let mut txn = self.doc.transact_mut();

		let current = current_map.to_json(&txn);

		let mut value: S::Value = yrs::encoding::serde::from_any(&current)?;
		change(&mut value);

		let Ok(Any::Map(changed)) = yrs::encoding::serde::to_any(&value) else {
			return Err(DocumentError::Malformed(format!("{}: not a map", S::NAME)));
		};

		match S::KIND {
			Kind::Collection => remove_gone_entries_and_write_changes(
				&current_map,
				&mut txn,
				&changed,
				S::APPEND_ONLY,
			),
			Kind::Singleton => write_fields_that_changed(
				&current_map,
				&mut txn,
				&changed,
				S::APPEND_ONLY,
			),
		}

		Ok(txn.encode_update_v1())
	}

	/// Checked before every write, and after applying updates from other
	/// devices, since one of them may have raised the requirements.
	pub fn can_write(&self, known: &[&str]) -> bool {
		let required = self.doc.get_or_insert_map("required_schemas");

		let txn = self.doc.transact();

		required.keys(&txn).all(|schema| known.contains(&schema))
	}

	/// Every section, by name, as one value each.
	fn sections(&self) -> HashMap<String, Any> {
		let txn = self.doc.transact();

		txn
			.root_refs()
			.map(|(name, section)| (name.to_string(), section.to_json(&txn)))
			.collect()
	}
}

/// Removes entries that are gone, and writes the changed fields of the rest.
fn remove_gone_entries_and_write_changes(
	section: &MapRef,
	txn: &mut TransactionMut,
	entries: &HashMap<String, Any>,
	append_only: &[&str],
) {
	let gone: Vec<String> = section
		.keys(txn)
		.filter(|id| !entries.contains_key(*id))
		.map(String::from)
		.collect();
	for id in gone {
		section.remove(txn, &id);
	}

	for (id, entry) in entries {
		let Any::Map(fields) = entry else { continue };
		let map = match section.get(txn, id) {
			Some(Out::YMap(map)) => map,
			_ => section.insert(txn, id.as_str(), MapPrelim::default()),
		};
		write_fields_that_changed(&map, txn, fields, append_only);
	}
}

fn write_fields_that_changed(
	map: &MapRef,
	txn: &mut TransactionMut,
	fields: &HashMap<String, Any>,
	append_only: &[&str],
) {
	for (key, value) in fields {
		let stored = map.get(txn, key);

		if let Any::Array(items) = value {
			// The append-only fields — the credential-usage log — merge:
			// a writer that has seen fewer uses extends what is stored,
			// never truncates it (the union across sessions IS the record).
			if append_only.contains(&key.as_str()) {
				match &stored {
					Some(Out::YArray(list)) => {
						let already = list.len(txn) as usize;
						for item in items.iter().skip(already) {
							list.push_back(txn, item.clone());
						}
					}
					_ => {
						map.insert(
							txn,
							key.as_str(),
							ArrayPrelim::from(items.iter().cloned()),
						);
					}
				}
				continue;
			}

			// Every other array REPLACES: an unchanged one is left alone,
			// and a changed one replaces the stored list wholesale —
			// setting `["a"]` and then `["b"]` reads back `["b"]`.
			if let Some(Out::YArray(list)) = &stored {
				let unchanged = list.len(txn) as usize == items.len()
					&& items.iter().enumerate().all(|(i, item)| {
						list.get(txn, i as u32) == Some(Out::Any(item.clone()))
					});
				if unchanged {
					continue;
				}
			}
			map.insert(txn, key.as_str(), ArrayPrelim::from(items.iter().cloned()));
			continue;
		}

		let unchanged = match &stored {
			Some(Out::Any(stored)) => stored == value,
			None => *value == Any::Null,
			_ => false,
		};

		if !unchanged {
			map.insert(txn, key.as_str(), value.clone());
		}
	}
}

type Result<T> = std::result::Result<T, DocumentError>;

#[derive(Debug, thiserror::Error)]
pub enum DocumentError {
	/// saved state, an update or a stored value can't be decoded
	#[error("can't decode: {0}")]
	Decode(#[from] yrs::encoding::read::Error),
	/// an update can't be applied to the document
	#[error("can't apply update: {0}")]
	Apply(#[from] yrs::error::UpdateError),
	/// a stored value doesn't match the schema
	#[error("malformed entry: {0}")]
	Malformed(String),
}
