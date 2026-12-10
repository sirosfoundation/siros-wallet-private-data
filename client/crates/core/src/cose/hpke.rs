use crate::{
	cose::{
		keys::{Key, RecipientKey},
		resources::{CoseError, Result},
	},
	deps::crypto::CryptoError,
};
use hpke::{
	Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable,
	aead::AesGcm256, kdf::HkdfSha384, kem::DhP384HkdfSha384, single_shot_open,
	single_shot_seal,
};
use p384::pkcs8::DecodePrivateKey;

// Suite
type Aead = AesGcm256;
type Kdf = HkdfSha384;
type Kem = DhP384HkdfSha384;

/// Seal a CEK for a recipient key.
///
/// Returns the encapsulated key and sealed CEK.
pub fn seal_cek(
	recipient_key: &RecipientKey,
	info: &[u8],
	cek: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
	let recipient_public_key =
		<Kem as KemTrait>::PublicKey::from_bytes(recipient_key.public().bytes())
			.map_err(|_| CoseError::Invalid("bad recipient key"))?;

	let (enc_key, sealed_cek) = single_shot_seal::<Aead, Kdf, Kem>(
		&OpModeS::Base,
		&recipient_public_key,
		info,
		cek,
		&[],
	)
	.map_err(|_| {
		CoseError::Crypto(CryptoError::Failed("failed to seal cek".into()))
	})?;

	Ok((enc_key.to_bytes().to_vec(), sealed_cek))
}

/// Open a sealed CEK with a private key.
///
/// Returns the opened CEK.
pub fn open_cek(
	private_key: &[u8],
	enc_key: &[u8],
	info: &[u8],
	sealed_cek: &[u8],
) -> Result<Vec<u8>> {
	let scalar = p384::SecretKey::from_pkcs8_der(private_key)
		.map_err(|_| {
			CoseError::Crypto(CryptoError::Failed("bad private key".into()))
		})?
		.to_bytes();

	let recipient_private_key =
		<Kem as KemTrait>::PrivateKey::from_bytes(&scalar).map_err(|_| {
			CoseError::Crypto(CryptoError::Failed("bad private key".into()))
		})?;

	let encapped_key = <Kem as KemTrait>::EncappedKey::from_bytes(enc_key)
		.map_err(|_| CoseError::Invalid("bad enc key"))?;

	let cek = single_shot_open::<Aead, Kdf, Kem>(
		&OpModeR::Base,
		&recipient_private_key,
		&encapped_key,
		info,
		sealed_cek,
		&[],
	)
	.map_err(|_| CoseError::DecryptFailed)?;

	Ok(cek)
}
