use yrs::{Doc, Map, Array, Transact, ReadTxn, StateVector, Update, Any, Out, MapPrelim, ArrayPrelim};
use yrs::updates::decoder::Decode;
use yrs::types::ToJson;

use crate::private_data::schemas::Section;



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
	pub fn apply(&mut self, update: &[u8]) -> Result<()> {
		let update = Update::decode_v1(update)?;

		self.doc.transact_mut().apply_update(update)?;

		Ok(())
	}

	/// Used whenever `PrivateData` reads anything, e.g. to show all
	/// credentials, or to read the settings.
	pub fn get<S: Section>(&self) -> Result<S::Value> {
		todo!()
	}

	/// Used whenever `PrivateData` changes anything, e.g. adding an issued
	/// credential, recording a use or changing a setting. `change` gets the
	/// current section; only what it changed is written, all in one
	/// transaction, and the update to send to other devices is returned.
	pub fn update<S: Section>(
		&mut self,
		change: impl FnOnce(&mut S::Value),
	) -> Result<Vec<u8>> {
		todo!()
	}

	/// Checked before every write, and after applying updates from other
	/// devices, since one of them may have raised the requirements.
	pub fn can_write(&self, known: &[&str]) -> bool {
		todo!()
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
	/// an entry with this id already exists; ids are never reused
	#[error("entry already exists")]
	AlreadyExists,
	/// a stored value doesn't match the schema
	#[error("malformed entry: {0}")]
	Malformed(String),
}
