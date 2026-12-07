use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use serde_bytes::{ByteBuf, Bytes};
use sha2::{Digest, Sha384, Sha512};

/// A hash together with its algorithm, encoded as the CBOR pair `[alg, hash]`
/// with COSE algorithm ids (RFC 9054).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Hash {
	Sha384([u8; 48]),
	Sha512([u8; 64]),
}

impl Hash {
	pub const SHA384: i64 = -43;
	pub const SHA512: i64 = -44;

	/// Hashes `data` with the algorithm writers use. Readers accept any
	/// supported one, so this can change without breaking stored hashes.
	pub fn new(data: &[u8]) -> Self {
		Self::sha512(data)
	}

	pub fn sha384(data: &[u8]) -> Self {
		let mut bytes = [0; 48];
		bytes.copy_from_slice(&Sha384::digest(data));

		Hash::Sha384(bytes)
	}

	pub fn sha512(data: &[u8]) -> Self {
		let mut bytes = [0; 64];
		bytes.copy_from_slice(&Sha512::digest(data));

		Hash::Sha512(bytes)
	}

	/// Whether `data` hashes to this hash, using this hash's algorithm.
	pub fn matches(&self, data: &[u8]) -> bool {
		match self {
			Hash::Sha384(_) => *self == Self::sha384(data),
			Hash::Sha512(_) => *self == Self::sha512(data),
		}
	}

	/// Hash `data` with the algorithm named by its COSE id.
	pub fn of(alg: i64, data: &[u8]) -> Result<Self, HashError> {
		match alg {
			Self::SHA384 => Ok(Self::sha384(data)),
			Self::SHA512 => Ok(Self::sha512(data)),
			_ => Err(HashError::UnsupportedAlgorithm(alg)),
		}
	}

	/// The CBOR `[alg, hash]` bytes. Base64url of these is the text form.
	pub fn to_bytes(&self) -> Result<Vec<u8>, HashError> {
		let mut bytes = Vec::new();
		ciborium::into_writer(self, &mut bytes)
			.map_err(|_| HashError::Invalid("encode failed"))?;

		Ok(bytes)
	}

	pub fn from_bytes(bytes: &[u8]) -> Result<Self, HashError> {
		let (alg, digest): (i64, ByteBuf) = ciborium::from_reader(bytes)
			.map_err(|_| HashError::Invalid("decode failed"))?;

		match alg {
			Self::SHA384 => digest.as_slice().try_into().map(Hash::Sha384),
			Self::SHA512 => digest.as_slice().try_into().map(Hash::Sha512),
			_ => return Err(HashError::UnsupportedAlgorithm(alg)),
		}
		.map_err(|_| HashError::Invalid("wrong length"))
	}

	/// The COSE algorithm id.
	pub(crate) fn cose_alg(&self) -> i64 {
		match self {
			Hash::Sha384(_) => Self::SHA384,
			Hash::Sha512(_) => Self::SHA512,
		}
	}

	pub(crate) fn digest(&self) -> &[u8] {
		match self {
			Hash::Sha384(b) => b,
			Hash::Sha512(b) => b,
		}
	}
}

impl Serialize for Hash {
	fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		(self.cose_alg(), Bytes::new(self.digest())).serialize(s)
	}
}

impl<'de> Deserialize<'de> for Hash {
	fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		let (alg, bytes): (i64, ByteBuf) = Deserialize::deserialize(d)?;

		match alg {
			Self::SHA384 => bytes.as_slice().try_into().map(Hash::Sha384),
			Self::SHA512 => bytes.as_slice().try_into().map(Hash::Sha512),
			_ => return Err(D::Error::custom("unsupported hash algorithm")),
		}
		.map_err(|_| D::Error::custom("wrong hash length"))
	}
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum HashError {
	#[error("unsupported hash algorithm: {0}")]
	UnsupportedAlgorithm(i64),
	#[error("invalid hash: {0}")]
	Invalid(&'static str),
}

#[cfg(test)]
mod tests {
	use super::*;
	use ciborium::value::Value;

	#[test]
	fn encodes_sha384_as_alg_and_byte_string() {
		let hash = Hash::sha384(b"abc");

		let value: Value = from_cbor(&to_cbor(&hash));

		assert_eq!(
			value,
			Value::Array(vec![
				Value::Integer((-43).into()),
				Value::Bytes(Sha384::digest(b"abc").to_vec()),
			])
		);
	}

	#[test]
	fn encodes_sha512_as_alg_and_byte_string() {
		let hash = Hash::sha512(b"abc");

		let value: Value = from_cbor(&to_cbor(&hash));

		assert_eq!(
			value,
			Value::Array(vec![
				Value::Integer((-44).into()),
				Value::Bytes(Sha512::digest(b"abc").to_vec()),
			])
		);
	}

	#[test]
	fn encoding_is_deterministic() {
		let bytes = to_cbor(&Hash::sha384(b"abc"));

		// Fixed-length array of 2, then -43 as a one-byte negative int, then a 48-byte string.
		assert_eq!(&bytes[..4], &[0x82, 0x38, 0x2a, 0x58]);
		assert_eq!(bytes[4], 48);
		assert_eq!(bytes.len(), 5 + 48);
	}

	#[test]
	fn round_trips_both_algorithms() {
		for hash in [Hash::sha384(b"abc"), Hash::sha512(b"abc")] {
			let decoded: Hash = from_cbor(&to_cbor(&hash));

			assert_eq!(decoded, hash);
		}
	}

	#[test]
	fn rejects_unsupported_algorithm() {
		let bytes = to_cbor(&Value::Array(vec![
			Value::Integer((-16).into()),
			Value::Bytes(vec![0; 32]),
		]));

		assert!(ciborium::from_reader::<Hash, _>(bytes.as_slice()).is_err());
	}

	#[test]
	fn rejects_wrong_length_for_algorithm() {
		let bytes = to_cbor(&Value::Array(vec![
			Value::Integer((-43).into()),
			Value::Bytes(vec![0; 64]),
		]));

		assert!(ciborium::from_reader::<Hash, _>(bytes.as_slice()).is_err());
	}

	#[test]
	fn sha384_is_the_sha384_digest() {
		let hash = Hash::sha384(b"abc");

		assert_eq!(hash.digest(), &Sha384::digest(b"abc")[..]);
		assert_eq!(hash.cose_alg(), -43);
	}

	#[test]
	fn sha512_is_the_sha512_digest() {
		let hash = Hash::sha512(b"abc");

		assert_eq!(hash.digest(), &Sha512::digest(b"abc")[..]);
		assert_eq!(hash.cose_alg(), -44);
	}

	#[test]
	fn new_writes_sha512() {
		assert_eq!(Hash::new(b"abc"), Hash::sha512(b"abc"));
	}

	#[test]
	fn of_picks_the_algorithm_by_cose_id() {
		assert_eq!(Hash::of(-43, b"abc").unwrap(), Hash::sha384(b"abc"));
		assert_eq!(Hash::of(-44, b"abc").unwrap(), Hash::sha512(b"abc"));
	}

	#[test]
	fn of_rejects_unsupported_algorithm() {
		assert!(matches!(
			Hash::of(-16, b"abc"),
			Err(HashError::UnsupportedAlgorithm(-16))
		));
	}

	#[test]
	fn same_data_with_different_algorithms_is_not_equal() {
		assert_ne!(Hash::sha384(b"abc"), Hash::sha512(b"abc"));
	}

	#[test]
	fn matches_the_data_it_was_made_from() {
		assert!(Hash::sha384(b"abc").matches(b"abc"));
		assert!(Hash::sha512(b"abc").matches(b"abc"));
	}

	#[test]
	fn does_not_match_other_data() {
		assert!(!Hash::sha384(b"abc").matches(b"abd"));
		assert!(!Hash::sha512(b"abc").matches(b"abd"));
	}

	#[test]
	fn does_not_match_when_the_digest_is_tampered() {
		let Hash::Sha384(mut bytes) = Hash::sha384(b"abc") else {
			unreachable!()
		};
		bytes[0] ^= 1;

		assert!(!Hash::Sha384(bytes).matches(b"abc"));
	}

	#[test]
	fn from_bytes_round_trips_to_bytes() {
		for hash in [Hash::sha384(b"abc"), Hash::sha512(b"abc")] {
			let restored = Hash::from_bytes(&hash.to_bytes().unwrap()).unwrap();

			assert_eq!(restored, hash);
		}
	}

	#[test]
	fn to_bytes_is_the_cbor_encoding() {
		let hash = Hash::sha384(b"abc");

		assert_eq!(hash.to_bytes().unwrap(), to_cbor(&hash));
	}

	#[test]
	fn from_bytes_rejects_unsupported_algorithm() {
		let bytes = to_cbor(&Value::Array(vec![
			Value::Integer((-16).into()),
			Value::Bytes(vec![0; 32]),
		]));

		assert!(matches!(
			Hash::from_bytes(&bytes),
			Err(HashError::UnsupportedAlgorithm(-16))
		));
	}

	#[test]
	fn from_bytes_rejects_wrong_length() {
		let bytes = to_cbor(&Value::Array(vec![
			Value::Integer((-44).into()),
			Value::Bytes(vec![0; 48]),
		]));

		assert!(matches!(
			Hash::from_bytes(&bytes),
			Err(HashError::Invalid(_))
		));
	}

	#[test]
	fn from_bytes_rejects_garbage() {
		assert!(matches!(
			Hash::from_bytes(b"not cbor"),
			Err(HashError::Invalid(_))
		));
	}

	fn to_cbor<T: Serialize>(value: &T) -> Vec<u8> {
		let mut bytes = Vec::new();
		ciborium::into_writer(value, &mut bytes).unwrap();
		bytes
	}

	fn from_cbor<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> T {
		ciborium::from_reader(bytes).unwrap()
	}
}
