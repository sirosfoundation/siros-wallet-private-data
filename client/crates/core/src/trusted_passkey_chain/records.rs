use crate::{
	hash::Hash,
	trusted_passkey_chain::{
		passkey::Passkey,
		resources::{Error, Result},
	},
};

/// Every record the chain's steps list, looked up by hash.
#[derive(Clone, Default)]
pub struct PasskeyRecords(Vec<PasskeyRecord>);

impl PasskeyRecords {
	pub fn find(&self, hash: &Hash) -> Option<&PasskeyRecord> {
		self.0.iter().find(|r| hash.matches(&r.bytes))
	}

	pub fn push(&mut self, record: PasskeyRecord) {
		self.0.push(record);
	}

	pub fn extend(&mut self, records: PasskeyRecords) {
		self.0.extend(records.0);
	}

	pub fn iter(&self) -> impl Iterator<Item = &PasskeyRecord> {
		self.0.iter()
	}

	/// The records a step lists, in order. A missing record makes the step
	/// invalid.
	pub fn resolve(&self, hashes: &[Hash]) -> Result<Vec<PasskeyRecord>> {
		hashes
			.iter()
			.map(|h| self.find(h).cloned().ok_or(Error::InvalidStep("missing")))
			.collect()
	}
}

impl From<Vec<PasskeyRecord>> for PasskeyRecords {
	fn from(records: Vec<PasskeyRecord>) -> Self {
		Self(records)
	}
}

impl FromIterator<PasskeyRecord> for PasskeyRecords {
	fn from_iter<T: IntoIterator<Item = PasskeyRecord>>(iter: T) -> Self {
		Self(iter.into_iter().collect())
	}
}

/// One passkey's keys, as a step lists it by hash.
/// A passkey that stays trusted keeps the same record in every later step,
/// and re-registering a passkey makes a new record under the same
/// credential ID.
#[derive(Clone)]
pub struct PasskeyRecord {
	bytes: Vec<u8>,
	passkey: Passkey,
	hash: Hash,
}

impl PasskeyRecord {
	/// Encodes `passkey` once. From then on its bytes are only copied, never
	/// re-encoded, so the hash stays the same.
	pub fn new(passkey: Passkey) -> Result<Self> {
		let mut bytes = Vec::new();
		ciborium::ser::into_writer(&passkey, &mut bytes)
			.map_err(|e| Error::Internal(e.to_string()))?;
		let hash = Hash::new(&bytes);

		Ok(Self {
			bytes,
			passkey,
			hash,
		})
	}

	/// For records fetched from the backend or a cache. Whether the record is
	/// the one a step lists is the caller's check, against the step's hash.
	pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
		let passkey = ciborium::de::from_reader(bytes)
			.map_err(|_| Error::InvalidStep("can't read passkey record"))?;

		Ok(Self {
			bytes: bytes.to_vec(),
			passkey,
			hash: Hash::new(bytes),
		})
	}

	/// The bytes as received or first encoded.
	pub fn to_bytes(&self) -> Vec<u8> {
		self.bytes.clone()
	}

	/// The bytes as received or first encoded, without copying.
	pub fn as_bytes(&self) -> &[u8] {
		&self.bytes
	}

	/// Whether both are the same record, byte for byte. This is the only way
	/// to tell if a passkey's entry changed.
	pub fn is_same_record(&self, other: &PasskeyRecord) -> bool {
		self.bytes == other.bytes
	}

	pub fn passkey(&self) -> &Passkey {
		&self.passkey
	}

	pub fn hash(&self) -> &Hash {
		&self.hash
	}
}
