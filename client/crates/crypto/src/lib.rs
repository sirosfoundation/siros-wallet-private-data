use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use aes_kw::KekAes256;
use hkdf::Hkdf;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use siros_wallet_private_data::algorithms::{Curve, EncryptAlg, SignAlg};
use siros_wallet_private_data::deps::crypto::{
	Crypto, CryptoError, RawKeyPair,
};

type Result<T> = std::result::Result<T, CryptoError>;

const KEY_LENGTH: usize = 32;
const WRAPPED_KEY_LENGTH: usize = KEY_LENGTH + 8;
const NONCE_LENGTH: usize = 12;
const TAG_LENGTH: usize = 16;
const SIGNATURE_LENGTH: usize = 64;

/// The chain's crypto, compiled in, with the same byte formats as the web's
/// WebCrypto. Each algorithm and curve is matched explicitly, so a new one
/// is a compile error here until it's supported.
pub struct RustCrypto;

impl Crypto for RustCrypto {
	async fn random(&self, len: usize) -> Result<Vec<u8>> {
		let mut bytes = vec![0u8; len];
		fill_random(&mut bytes)?;
		Ok(bytes)
	}

	async fn sha256(&self, _data: &[u8]) -> Result<Vec<u8>> {
		Err(CryptoError::NotImplemented)
	}

	async fn hkdf(
		&self,
		ikm: &[u8],
		salt: &[u8],
		info: &[u8],
	) -> Result<Vec<u8>> {
		let mut okm = vec![0u8; KEY_LENGTH];
		Hkdf::<Sha256>::new(Some(salt), ikm)
			.expand(info, &mut okm)
			.map_err(|_| failed("hkdf failed"))?;
		Ok(okm)
	}

	async fn encrypt(
		&self,
		alg: EncryptAlg,
		key: &[u8],
		plaintext: &[u8],
		aad: &[u8],
	) -> Result<Vec<u8>> {
		match alg {
			EncryptAlg::A256Gcm => aes_gcm_encrypt(key, plaintext, aad),
		}
	}

	async fn decrypt(
		&self,
		alg: EncryptAlg,
		key: &[u8],
		sealed: &[u8],
		aad: &[u8],
	) -> Result<Vec<u8>> {
		match alg {
			EncryptAlg::A256Gcm => aes_gcm_decrypt(key, sealed, aad),
		}
	}

	async fn wrap_key(&self, kek: &[u8], key: &[u8]) -> Result<Vec<u8>> {
		let mut out = [0u8; WRAPPED_KEY_LENGTH];
		kek_from(kek)?
			.wrap(key, &mut out)
			.map_err(|_| failed("key wrapping failed"))?;
		Ok(out.to_vec())
	}

	async fn unwrap_key(&self, kek: &[u8], wrapped: &[u8]) -> Result<Vec<u8>> {
		if wrapped.len() != WRAPPED_KEY_LENGTH {
			return Err(failed(format!(
				"wrapped key must be {WRAPPED_KEY_LENGTH} bytes"
			)));
		}
		let mut out = [0u8; KEY_LENGTH];
		kek_from(kek)?
			.unwrap(wrapped, &mut out)
			.map_err(|_| failed("key unwrapping failed"))?;
		Ok(out.to_vec())
	}

	async fn ecdh_generate(&self, curve: Curve) -> Result<RawKeyPair> {
		match curve {
			Curve::P256 => p256_generate(),
			Curve::P384 => p384_generate(),
			Curve::P521 => Err(CryptoError::NotImplemented),
		}
	}

	async fn ecdh(
		&self,
		curve: Curve,
		private: &[u8],
		public: &[u8],
	) -> Result<Vec<u8>> {
		match curve {
			Curve::P256 => p256_ecdh(private, public),
			Curve::P384 => p384_ecdh(private, public),
			Curve::P521 => Err(CryptoError::NotImplemented),
		}
	}

	async fn sign_generate(&self, alg: SignAlg) -> Result<RawKeyPair> {
		match alg {
			SignAlg::Es256 => p256_generate(),
		}
	}

	async fn sign(
		&self,
		alg: SignAlg,
		private: &[u8],
		data: &[u8],
	) -> Result<Vec<u8>> {
		match alg {
			SignAlg::Es256 => es256_sign(private, data),
		}
	}

	async fn verify(
		&self,
		alg: SignAlg,
		public: &[u8],
		data: &[u8],
		signature: &[u8],
	) -> Result<bool> {
		match alg {
			SignAlg::Es256 => es256_verify(public, data, signature),
		}
	}

	async fn local_encrypt(
		&self,
		_plaintext: &[u8],
		_aad: &[u8],
	) -> Result<Vec<u8>> {
		Err(CryptoError::NotImplemented)
	}

	async fn local_decrypt(
		&self,
		_sealed: &[u8],
		_aad: &[u8],
	) -> Result<Vec<u8>> {
		Err(CryptoError::NotImplemented)
	}

	async fn compress(&self, _data: &[u8]) -> Result<Vec<u8>> {
		Err(CryptoError::NotImplemented)
	}

	async fn decompress(&self, _data: &[u8], _max: usize) -> Result<Vec<u8>> {
		Err(CryptoError::NotImplemented)
	}
}

/// A P-256 key pair: PKCS#8 private key, uncompressed SEC1 public key. Used
/// for both ES256 and ECDH on P-256.
fn p256_generate() -> Result<RawKeyPair> {
	let secret = p256::SecretKey::random(&mut OsRng);
	let private = secret
		.to_pkcs8_der()
		.map_err(|_| failed("can't encode private key"))?;
	Ok(RawKeyPair {
		private: private.as_bytes().to_vec(),
		public: secret
			.public_key()
			.to_encoded_point(false)
			.as_bytes()
			.to_vec(),
	})
}

/// A P-384 key pair, in the same formats as `p256_generate`.
fn p384_generate() -> Result<RawKeyPair> {
	let secret = p384::SecretKey::random(&mut OsRng);
	let private = secret
		.to_pkcs8_der()
		.map_err(|_| failed("can't encode private key"))?;
	Ok(RawKeyPair {
		private: private.as_bytes().to_vec(),
		public: secret
			.public_key()
			.to_encoded_point(false)
			.as_bytes()
			.to_vec(),
	})
}

fn p256_ecdh(private: &[u8], public: &[u8]) -> Result<Vec<u8>> {
	let secret = p256::SecretKey::from_pkcs8_der(private)
		.map_err(|_| failed("private key is not a PKCS#8 P-256 key"))?;
	let public = p256_public_key(public)?;
	let shared =
		p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
	Ok(shared.raw_secret_bytes().to_vec())
}

fn p384_ecdh(private: &[u8], public: &[u8]) -> Result<Vec<u8>> {
	let secret = p384::SecretKey::from_pkcs8_der(private)
		.map_err(|_| failed("private key is not a PKCS#8 P-384 key"))?;
	check_uncompressed(public, Curve::P384)?;
	let public = p384::PublicKey::from_sec1_bytes(public)
		.map_err(|_| failed("public key is not a point on P-384"))?;
	let shared =
		p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
	Ok(shared.raw_secret_bytes().to_vec())
}

fn es256_sign(private: &[u8], data: &[u8]) -> Result<Vec<u8>> {
	let secret = p256::SecretKey::from_pkcs8_der(private)
		.map_err(|_| failed("private key is not a PKCS#8 P-256 key"))?;
	let signature: Signature = SigningKey::from(secret)
		.try_sign(data)
		.map_err(|_| failed("signing failed"))?;
	Ok(signature.to_bytes().to_vec())
}

/// False for a wrong or malformed signature; an error for a broken key.
fn es256_verify(public: &[u8], data: &[u8], signature: &[u8]) -> Result<bool> {
	let key = VerifyingKey::from(p256_public_key(public)?);
	if signature.len() != SIGNATURE_LENGTH {
		return Ok(false);
	}
	let Ok(signature) = Signature::from_slice(signature) else {
		return Ok(false);
	};
	Ok(key.verify(data, &signature).is_ok())
}

fn p256_public_key(bytes: &[u8]) -> Result<p256::PublicKey> {
	check_uncompressed(bytes, Curve::P256)?;
	p256::PublicKey::from_sec1_bytes(bytes)
		.map_err(|_| failed("public key is not a point on P-256"))
}

/// Only the uncompressed form is accepted, the one the core writes.
fn check_uncompressed(bytes: &[u8], curve: Curve) -> Result<()> {
	let length = 1 + 2 * curve.coordinate_size();
	if bytes.len() != length || bytes[0] != 0x04 {
		return Err(failed(format!(
			"public key must be an uncompressed {curve:?} point: {length} bytes starting with 0x04"
		)));
	}
	Ok(())
}

fn aes_gcm_encrypt(
	key: &[u8],
	plaintext: &[u8],
	aad: &[u8],
) -> Result<Vec<u8>> {
	let cipher = aes_gcm_key(key)?;
	let mut nonce = [0u8; NONCE_LENGTH];
	fill_random(&mut nonce)?;
	let ciphertext = cipher
		.encrypt(
			&Nonce::from(nonce),
			Payload {
				msg: plaintext,
				aad,
			},
		)
		.map_err(|_| failed("encryption failed"))?;
	Ok([nonce.as_slice(), &ciphertext].concat())
}

fn aes_gcm_decrypt(key: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
	let cipher = aes_gcm_key(key)?;
	if sealed.len() < NONCE_LENGTH + TAG_LENGTH {
		return Err(failed(format!(
			"sealed must be at least {} bytes (nonce and tag), got {}",
			NONCE_LENGTH + TAG_LENGTH,
			sealed.len()
		)));
	}
	let (nonce, ciphertext) = sealed.split_at(NONCE_LENGTH);
	let nonce: [u8; NONCE_LENGTH] =
		nonce.try_into().map_err(|_| failed("bad nonce"))?;
	cipher
		.decrypt(
			&Nonce::from(nonce),
			Payload {
				msg: ciphertext,
				aad,
			},
		)
		.map_err(|_| {
			failed("decryption failed: wrong key, wrong aad or tampered data")
		})
}

// try_fill_bytes, so a failing OS source is an error instead of a panic across the FFI.
fn fill_random(bytes: &mut [u8]) -> Result<()> {
	OsRng
		.try_fill_bytes(bytes)
		.map_err(|_| failed("the OS gave no randomness"))
}

fn aes_gcm_key(key: &[u8]) -> Result<Aes256Gcm> {
	if key.len() != KEY_LENGTH {
		return Err(failed(format!(
			"key must be {KEY_LENGTH} bytes, got {}",
			key.len()
		)));
	}
	Aes256Gcm::new_from_slice(key).map_err(|_| failed("bad AES-256 key"))
}

fn kek_from(kek: &[u8]) -> Result<KekAes256> {
	let kek: [u8; 32] = kek
		.try_into()
		.map_err(|_| failed("key-encryption key must be 32 bytes"))?;
	Ok(KekAes256::from(kek))
}

fn failed(message: impl Into<String>) -> CryptoError {
	CryptoError::Failed(message.into())
}

#[cfg(test)]
mod tests {
	use pollster::block_on;

	use super::*;

	const KEY: [u8; 32] = [7; 32];
	const AAD: &[u8] = b"aad";
	const ENC: EncryptAlg = EncryptAlg::A256Gcm;
	const ES256: SignAlg = SignAlg::Es256;
	/// The curves with ECDH support. P-521 is checked separately.
	const CURVES: [Curve; 2] = [Curve::P256, Curve::P384];

	#[test]
	fn random_returns_the_requested_length() {
		assert_eq!(block_on(RustCrypto.random(0)).unwrap().len(), 0);
		assert_eq!(block_on(RustCrypto.random(100_000)).unwrap().len(), 100_000);
	}

	#[test]
	fn random_does_not_repeat() {
		let a = block_on(RustCrypto.random(32)).unwrap();
		let b = block_on(RustCrypto.random(32)).unwrap();
		assert_ne!(a, b);
	}

	#[test]
	fn hkdf_matches_rfc_5869_test_case_1() {
		let okm = block_on(RustCrypto.hkdf(
			&[0x0b; 22],
			&hex("000102030405060708090a0b0c"),
			&hex("f0f1f2f3f4f5f6f7f8f9"),
		))
		.unwrap();
		assert_eq!(
			okm,
			hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf")
		);
	}

	#[test]
	fn decrypt_opens_a_known_aes_256_gcm_vector() {
		// GCM spec test case 14: zero key and nonce, 16 zero bytes, as nonce || ciphertext || tag.
		let sealed = [
			vec![0u8; NONCE_LENGTH],
			hex("cea7403d4d606b6e074ec5d3baf39d18"),
			hex("d0d1c8a799996bf0265b98b5d48ab919"),
		]
		.concat();
		let plaintext =
			block_on(RustCrypto.decrypt(ENC, &[0; 32], &sealed, &[])).unwrap();
		assert_eq!(plaintext, vec![0u8; 16]);
	}

	#[test]
	fn encrypt_then_decrypt_round_trips() {
		let sealed =
			block_on(RustCrypto.encrypt(ENC, &KEY, b"secret", AAD)).unwrap();
		let plaintext =
			block_on(RustCrypto.decrypt(ENC, &KEY, &sealed, AAD)).unwrap();
		assert_eq!(plaintext, b"secret");
	}

	#[test]
	fn encrypt_returns_nonce_ciphertext_and_tag() {
		let sealed =
			block_on(RustCrypto.encrypt(ENC, &KEY, b"secret", AAD)).unwrap();
		assert_eq!(sealed.len(), NONCE_LENGTH + b"secret".len() + TAG_LENGTH);
	}

	#[test]
	fn encrypt_uses_a_fresh_nonce_each_time() {
		let a = block_on(RustCrypto.encrypt(ENC, &KEY, b"secret", AAD)).unwrap();
		let b = block_on(RustCrypto.encrypt(ENC, &KEY, b"secret", AAD)).unwrap();
		assert_ne!(a[..NONCE_LENGTH], b[..NONCE_LENGTH]);
	}

	#[test]
	fn encrypt_rejects_a_key_that_is_not_32_bytes() {
		assert!(
			block_on(RustCrypto.encrypt(ENC, &[7; 16], b"secret", AAD)).is_err()
		);
	}

	#[test]
	fn decrypt_rejects_the_wrong_key() {
		let sealed =
			block_on(RustCrypto.encrypt(ENC, &KEY, b"secret", AAD)).unwrap();
		assert!(block_on(RustCrypto.decrypt(ENC, &[8; 32], &sealed, AAD)).is_err());
	}

	#[test]
	fn decrypt_rejects_the_wrong_aad() {
		let sealed =
			block_on(RustCrypto.encrypt(ENC, &KEY, b"secret", AAD)).unwrap();
		assert!(
			block_on(RustCrypto.decrypt(ENC, &KEY, &sealed, b"other")).is_err()
		);
	}

	#[test]
	fn decrypt_rejects_any_changed_byte() {
		let sealed =
			block_on(RustCrypto.encrypt(ENC, &KEY, b"secret", AAD)).unwrap();
		for i in 0..sealed.len() {
			let result =
				block_on(RustCrypto.decrypt(ENC, &KEY, &flip(&sealed, i), AAD));
			assert!(result.is_err(), "accepted a change at byte {i}");
		}
	}

	#[test]
	fn decrypt_rejects_input_shorter_than_nonce_and_tag() {
		let short = [0u8; NONCE_LENGTH + TAG_LENGTH - 1];
		assert!(block_on(RustCrypto.decrypt(ENC, &KEY, &short, AAD)).is_err());
	}

	#[test]
	fn signing_keys_are_pkcs8_p256_and_uncompressed_sec1() {
		let keys = block_on(RustCrypto.sign_generate(ES256)).unwrap();
		assert!(is_pkcs8_on(Curve::P256, &keys.private));
		assert_eq!(keys.public.len(), 65);
		assert_eq!(keys.public[0], 0x04);
	}

	#[test]
	fn ecdh_keys_are_pkcs8_and_uncompressed_sec1_on_the_asked_curve() {
		for curve in CURVES {
			let keys = block_on(RustCrypto.ecdh_generate(curve)).unwrap();
			assert!(is_pkcs8_on(curve, &keys.private), "{curve:?}");
			for other in CURVES.into_iter().filter(|c| *c != curve) {
				assert!(!is_pkcs8_on(other, &keys.private), "{curve:?} as {other:?}");
			}
			assert_eq!(keys.public.len(), 1 + 2 * curve.coordinate_size());
			assert_eq!(keys.public[0], 0x04);
		}
	}

	#[test]
	fn ecdh_supports_the_current_curve() {
		let keys = block_on(RustCrypto.ecdh_generate(Curve::CURRENT)).unwrap();
		let secret =
			block_on(RustCrypto.ecdh(Curve::CURRENT, &keys.private, &keys.public));
		assert!(secret.is_ok());
	}

	#[test]
	fn ecdh_gives_both_sides_the_same_coordinate_sized_secret() {
		for curve in CURVES {
			let alice = block_on(RustCrypto.ecdh_generate(curve)).unwrap();
			let bob = block_on(RustCrypto.ecdh_generate(curve)).unwrap();
			let from_alice =
				block_on(RustCrypto.ecdh(curve, &alice.private, &bob.public)).unwrap();
			let from_bob =
				block_on(RustCrypto.ecdh(curve, &bob.private, &alice.public)).unwrap();
			assert_eq!(from_alice, from_bob, "{curve:?}");
			assert_eq!(from_alice.len(), curve.coordinate_size(), "{curve:?}");
		}
	}

	#[test]
	fn ecdh_rejects_a_compressed_public_key() {
		for curve in CURVES {
			let alice = block_on(RustCrypto.ecdh_generate(curve)).unwrap();
			let result =
				block_on(RustCrypto.ecdh(curve, &alice.private, &compressed(curve)));
			assert!(result.is_err(), "{curve:?}");
		}
	}

	#[test]
	fn ecdh_rejects_a_point_off_the_curve() {
		for curve in CURVES {
			let alice = block_on(RustCrypto.ecdh_generate(curve)).unwrap();
			let result =
				block_on(RustCrypto.ecdh(curve, &alice.private, &off_curve(curve)));
			assert!(result.is_err(), "{curve:?}");
		}
	}

	#[test]
	fn ecdh_rejects_a_private_key_that_is_not_pkcs8() {
		for curve in CURVES {
			let bob = block_on(RustCrypto.ecdh_generate(curve)).unwrap();
			let result = block_on(RustCrypto.ecdh(curve, b"not a key", &bob.public));
			assert!(result.is_err(), "{curve:?}");
		}
	}

	#[test]
	fn ecdh_rejects_keys_from_another_curve() {
		for curve in CURVES {
			let own = block_on(RustCrypto.ecdh_generate(curve)).unwrap();
			for other in CURVES.into_iter().filter(|c| *c != curve) {
				let foreign = block_on(RustCrypto.ecdh_generate(other)).unwrap();
				let foreign_public =
					block_on(RustCrypto.ecdh(curve, &own.private, &foreign.public));
				let foreign_private =
					block_on(RustCrypto.ecdh(curve, &foreign.private, &own.public));
				assert!(foreign_public.is_err(), "{other:?} public on {curve:?}");
				assert!(foreign_private.is_err(), "{other:?} private on {curve:?}");
			}
		}
	}

	#[test]
	fn p521_is_not_implemented() {
		let generated = block_on(RustCrypto.ecdh_generate(Curve::P521));
		let agreed = block_on(RustCrypto.ecdh(Curve::P521, &[], &[]));
		assert!(matches!(generated, Err(CryptoError::NotImplemented)));
		assert!(matches!(agreed, Err(CryptoError::NotImplemented)));
	}

	#[test]
	fn a_signature_is_64_bytes_and_verifies() {
		let keys = block_on(RustCrypto.sign_generate(ES256)).unwrap();
		let signature =
			block_on(RustCrypto.sign(ES256, &keys.private, b"data")).unwrap();
		assert_eq!(signature.len(), SIGNATURE_LENGTH);
		assert!(
			block_on(RustCrypto.verify(ES256, &keys.public, b"data", &signature))
				.unwrap()
		);
	}

	#[test]
	fn verify_is_false_for_other_data() {
		let keys = block_on(RustCrypto.sign_generate(ES256)).unwrap();
		let signature =
			block_on(RustCrypto.sign(ES256, &keys.private, b"data")).unwrap();
		assert!(
			!block_on(RustCrypto.verify(ES256, &keys.public, b"other", &signature))
				.unwrap()
		);
	}

	#[test]
	fn verify_is_false_for_another_key() {
		let keys = block_on(RustCrypto.sign_generate(ES256)).unwrap();
		let other = block_on(RustCrypto.sign_generate(ES256)).unwrap();
		let signature =
			block_on(RustCrypto.sign(ES256, &keys.private, b"data")).unwrap();
		assert!(
			!block_on(RustCrypto.verify(ES256, &other.public, b"data", &signature))
				.unwrap()
		);
	}

	#[test]
	fn verify_is_false_for_any_changed_signature_byte() {
		let keys = block_on(RustCrypto.sign_generate(ES256)).unwrap();
		let signature =
			block_on(RustCrypto.sign(ES256, &keys.private, b"data")).unwrap();
		for i in 0..signature.len() {
			let changed = flip(&signature, i);
			let valid =
				block_on(RustCrypto.verify(ES256, &keys.public, b"data", &changed))
					.unwrap();
			assert!(!valid, "accepted a change at byte {i}");
		}
	}

	#[test]
	fn verify_is_false_for_a_malformed_signature() {
		let keys = block_on(RustCrypto.sign_generate(ES256)).unwrap();
		let signature =
			block_on(RustCrypto.sign(ES256, &keys.private, b"data")).unwrap();
		for malformed in [
			vec![],
			signature[..SIGNATURE_LENGTH - 1].to_vec(),
			[signature.as_slice(), &[0]].concat(),
			vec![0; SIGNATURE_LENGTH],
		] {
			let valid =
				block_on(RustCrypto.verify(ES256, &keys.public, b"data", &malformed))
					.unwrap();
			assert!(!valid, "accepted a {}-byte signature", malformed.len());
		}
	}

	#[test]
	fn verify_errors_for_a_broken_public_key() {
		let keys = block_on(RustCrypto.sign_generate(ES256)).unwrap();
		let signature =
			block_on(RustCrypto.sign(ES256, &keys.private, b"data")).unwrap();
		let p384 = block_on(RustCrypto.ecdh_generate(Curve::P384)).unwrap();
		for broken in [
			vec![],
			keys.public[..64].to_vec(),
			off_curve(Curve::P256),
			compressed(Curve::P256),
			p384.public,
		] {
			let result =
				block_on(RustCrypto.verify(ES256, &broken, b"data", &signature));
			assert!(result.is_err(), "accepted a {}-byte key", broken.len());
		}
	}

	#[test]
	fn sign_rejects_a_private_key_that_is_not_pkcs8() {
		assert!(block_on(RustCrypto.sign(ES256, b"not a key", b"data")).is_err());
	}

	#[test]
	fn sign_rejects_a_p384_private_key() {
		let p384 = block_on(RustCrypto.ecdh_generate(Curve::P384)).unwrap();
		assert!(block_on(RustCrypto.sign(ES256, &p384.private, b"data")).is_err());
	}

	#[test]
	fn wrap_key_matches_rfc_3394_section_4_6() {
		let kek =
			hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
		let key =
			hex("00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f");

		let wrapped = block_on(RustCrypto.wrap_key(&kek, &key)).unwrap();

		assert_eq!(
			wrapped,
			hex(
				"28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21"
			)
		);
	}

	#[test]
	fn unwrap_key_matches_rfc_3394_section_4_6() {
		let kek =
			hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
		let wrapped = hex(
			"28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21",
		);

		let key = block_on(RustCrypto.unwrap_key(&kek, &wrapped)).unwrap();

		assert_eq!(
			key,
			hex("00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f")
		);
	}

	#[test]
	fn wrap_then_unwrap_round_trips() {
		let key = block_on(RustCrypto.random(32)).unwrap();

		let wrapped = block_on(RustCrypto.wrap_key(&KEY, &key)).unwrap();
		let unwrapped = block_on(RustCrypto.unwrap_key(&KEY, &wrapped)).unwrap();

		assert_eq!(wrapped.len(), 40);
		assert_eq!(unwrapped, key);
	}

	#[test]
	fn wrapped_key_does_not_contain_the_key() {
		let key = [9u8; 32];

		let wrapped = block_on(RustCrypto.wrap_key(&KEY, &key)).unwrap();

		assert!(!wrapped.windows(8).any(|w| w == &key[..8]));
	}

	#[test]
	fn unwrap_key_rejects_the_wrong_kek() {
		let wrapped = block_on(RustCrypto.wrap_key(&KEY, &[9; 32])).unwrap();

		assert!(block_on(RustCrypto.unwrap_key(&[8; 32], &wrapped)).is_err());
	}

	#[test]
	fn unwrap_key_rejects_every_changed_byte() {
		let wrapped = block_on(RustCrypto.wrap_key(&KEY, &[9; 32])).unwrap();

		for index in 0..wrapped.len() {
			let changed = flip(&wrapped, index);
			assert!(
				block_on(RustCrypto.unwrap_key(&KEY, &changed)).is_err(),
				"accepted a change at byte {index}"
			);
		}
	}

	#[test]
	fn unwrap_key_rejects_all_zeros() {
		assert!(block_on(RustCrypto.unwrap_key(&KEY, &[0; 40])).is_err());
	}

	#[test]
	fn wrap_key_rejects_a_kek_that_is_not_32_bytes() {
		for length in [0, 16, 31, 33, 64] {
			assert!(
				block_on(RustCrypto.wrap_key(&vec![7; length], &[9; 32])).is_err(),
				"accepted a {length}-byte kek"
			);
		}
	}

	#[test]
	fn wrap_key_rejects_a_key_that_is_not_32_bytes() {
		for length in [0, 8, 16, 24, 31, 33, 40] {
			assert!(
				block_on(RustCrypto.wrap_key(&KEY, &vec![9; length])).is_err(),
				"wrapped a {length}-byte key"
			);
		}
	}

	#[test]
	fn unwrap_key_rejects_a_kek_that_is_not_32_bytes() {
		let wrapped = block_on(RustCrypto.wrap_key(&KEY, &[9; 32])).unwrap();

		for length in [0, 16, 31, 33] {
			assert!(
				block_on(RustCrypto.unwrap_key(&vec![7; length], &wrapped)).is_err(),
				"accepted a {length}-byte kek"
			);
		}
	}

	#[test]
	fn unwrap_key_rejects_a_wrapped_key_that_is_not_40_bytes() {
		let wrapped = block_on(RustCrypto.wrap_key(&KEY, &[9; 32])).unwrap();

		for length in [0, 8, 24, 32, 39] {
			assert!(
				block_on(RustCrypto.unwrap_key(&KEY, &wrapped[..length])).is_err(),
				"accepted {length} bytes"
			);
		}
		let longer = [wrapped.as_slice(), &[0; 8]].concat();
		assert!(block_on(RustCrypto.unwrap_key(&KEY, &longer)).is_err());
	}

	#[test]
	fn ecdh_secret_unwraps_what_the_other_side_wrapped() {
		// The flow wallet-frontend uses: a throwaway key wraps for a recipient,
		// and the recipient unwraps with its own private key. Its raw P-256
		// secret is used as the 32-byte kek directly.
		let p256 = Curve::P256;
		let throwaway = block_on(RustCrypto.ecdh_generate(p256)).unwrap();
		let recipient = block_on(RustCrypto.ecdh_generate(p256)).unwrap();
		let content_key = block_on(RustCrypto.random(32)).unwrap();

		let sender_kek =
			block_on(RustCrypto.ecdh(p256, &throwaway.private, &recipient.public))
				.unwrap();
		let wrapped =
			block_on(RustCrypto.wrap_key(&sender_kek, &content_key)).unwrap();
		let recipient_kek =
			block_on(RustCrypto.ecdh(p256, &recipient.private, &throwaway.public))
				.unwrap();
		let unwrapped =
			block_on(RustCrypto.unwrap_key(&recipient_kek, &wrapped)).unwrap();

		assert_eq!(unwrapped, content_key);
	}

	#[test]
	fn ecdh_secret_of_another_recipient_does_not_unwrap() {
		let p256 = Curve::P256;
		let throwaway = block_on(RustCrypto.ecdh_generate(p256)).unwrap();
		let recipient = block_on(RustCrypto.ecdh_generate(p256)).unwrap();
		let stranger = block_on(RustCrypto.ecdh_generate(p256)).unwrap();

		let kek =
			block_on(RustCrypto.ecdh(p256, &throwaway.private, &recipient.public))
				.unwrap();
		let wrapped = block_on(RustCrypto.wrap_key(&kek, &[9; 32])).unwrap();
		let stranger_kek =
			block_on(RustCrypto.ecdh(p256, &stranger.private, &throwaway.public))
				.unwrap();

		assert!(block_on(RustCrypto.unwrap_key(&stranger_kek, &wrapped)).is_err());
	}

	#[test]
	fn unused_methods_are_not_implemented() {
		assert!(block_on(RustCrypto.sha256(b"data")).is_err());
		assert!(block_on(RustCrypto.local_encrypt(b"data", AAD)).is_err());
		assert!(block_on(RustCrypto.local_decrypt(b"data", AAD)).is_err());
		assert!(block_on(RustCrypto.compress(b"data")).is_err());
		assert!(block_on(RustCrypto.decompress(b"data", 100)).is_err());
	}

	fn hex(text: &str) -> Vec<u8> {
		(0..text.len())
			.step_by(2)
			.map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
			.collect()
	}

	fn flip(bytes: &[u8], index: usize) -> Vec<u8> {
		let mut changed = bytes.to_vec();
		changed[index] ^= 1;
		changed
	}

	/// The right length in the uncompressed format, but (0, 0) isn't on the
	/// curve.
	fn off_curve(curve: Curve) -> Vec<u8> {
		[[0x04].as_slice(), &vec![0; 2 * curve.coordinate_size()]].concat()
	}

	/// A valid point, but in the compressed form the core never writes.
	fn compressed(curve: Curve) -> Vec<u8> {
		match curve {
			Curve::P256 => p256::SecretKey::random(&mut OsRng)
				.public_key()
				.to_encoded_point(true)
				.as_bytes()
				.to_vec(),
			Curve::P384 => p384::SecretKey::random(&mut OsRng)
				.public_key()
				.to_encoded_point(true)
				.as_bytes()
				.to_vec(),
			Curve::P521 => unimplemented!("no P-521 support"),
		}
	}

	fn is_pkcs8_on(curve: Curve, der: &[u8]) -> bool {
		match curve {
			Curve::P256 => p256::SecretKey::from_pkcs8_der(der).is_ok(),
			Curve::P384 => p384::SecretKey::from_pkcs8_der(der).is_ok(),
			Curve::P521 => unimplemented!("no P-521 support"),
		}
	}
}
