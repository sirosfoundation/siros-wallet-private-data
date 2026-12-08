use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use aes_kw::KekAes256;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use hkdf::Hkdf;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use p256::{PublicKey, SecretKey};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

use crate::algorithms::{Curve, EncryptAlg, SignAlg};

use super::crypto::{Crypto, CryptoError, RawKeyPair};

type Result<T> = std::result::Result<T, CryptoError>;

const NONCE_LEN: usize = 12;
const CEK_LEN: usize = 32;
const WRAPPED_LEN: usize = CEK_LEN + 8;

pub struct TestCrypto {
	/// Encrypts what the device keeps for itself.
	device_key: [u8; 32],
}

impl TestCrypto {
	pub fn new(device_key: &[u8; 32]) -> Self {
		Self {
			device_key: *device_key,
		}
	}
}

impl Crypto for TestCrypto {
	async fn random(&self, len: usize) -> Result<Vec<u8>> {
		let mut bytes = vec![0u8; len];
		OsRng.fill_bytes(&mut bytes);
		Ok(bytes)
	}

	async fn sha256(&self, data: &[u8]) -> Result<Vec<u8>> {
		Ok(Sha256::digest(data).to_vec())
	}

	async fn hkdf(
		&self,
		ikm: &[u8],
		salt: &[u8],
		info: &[u8],
	) -> Result<Vec<u8>> {
		let mut okm = vec![0u8; 32];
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
		let mut out = [0u8; WRAPPED_LEN];
		kek_from(kek)?
			.wrap(key, &mut out)
			.map_err(|_| failed("key wrapping failed"))?;
		Ok(out.to_vec())
	}

	async fn unwrap_key(&self, kek: &[u8], wrapped: &[u8]) -> Result<Vec<u8>> {
		if wrapped.len() != WRAPPED_LEN {
			return Err(failed(format!("wrapped key must be {WRAPPED_LEN} bytes")));
		}
		let mut out = [0u8; CEK_LEN];
		kek_from(kek)?
			.unwrap(wrapped, &mut out)
			.map_err(|_| failed("key unwrapping failed"))?;
		Ok(out.to_vec())
	}

	async fn ecdh_generate(&self, curve: Curve) -> Result<RawKeyPair> {
		match curve {
			Curve::P256 => p256_key_pair(),
			Curve::P384 => p384_key_pair(),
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
			SignAlg::Es256 => p256_key_pair(),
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
			SignAlg::Es256 => Ok(es256_verify(public, data, signature)),
		}
	}

	async fn local_encrypt(
		&self,
		plaintext: &[u8],
		aad: &[u8],
	) -> Result<Vec<u8>> {
		aes_gcm_encrypt(&self.device_key, plaintext, aad)
	}

	async fn local_decrypt(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
		aes_gcm_decrypt(&self.device_key, sealed, aad)
	}

	async fn compress(&self, data: &[u8]) -> Result<Vec<u8>> {
		let mut deflate = DeflateEncoder::new(Vec::new(), Compression::default());
		deflate.write_all(data).map_err(|e| failed(e.to_string()))?;
		deflate.finish().map_err(|e| failed(e.to_string()))
	}

	async fn decompress(&self, data: &[u8], max: usize) -> Result<Vec<u8>> {
		let mut out = Vec::new();
		DeflateDecoder::new(data)
			.take(max as u64 + 1)
			.read_to_end(&mut out)
			.map_err(|e| failed(e.to_string()))?;
		if out.len() > max {
			return Err(failed("decompressed data too large"));
		}
		Ok(out)
	}
}

fn failed(message: impl Into<String>) -> CryptoError {
	CryptoError::Failed(message.into())
}

/// The same keys work for ECDH and ECDSA.
fn p256_key_pair() -> Result<RawKeyPair> {
	let secret = SecretKey::random(&mut OsRng);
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
	let secret = SecretKey::from_pkcs8_der(private)
		.map_err(|_| failed("bad private key"))?;
	let public =
		PublicKey::from_sec1_bytes(public).map_err(|_| failed("bad public key"))?;
	let shared =
		p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
	Ok(shared.raw_secret_bytes().to_vec())
}

fn p384_key_pair() -> Result<RawKeyPair> {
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

fn p384_ecdh(private: &[u8], public: &[u8]) -> Result<Vec<u8>> {
	let secret = p384::SecretKey::from_pkcs8_der(private)
		.map_err(|_| failed("bad private key"))?;
	let public = p384::PublicKey::from_sec1_bytes(public)
		.map_err(|_| failed("bad public key"))?;
	let shared =
		p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
	Ok(shared.raw_secret_bytes().to_vec())
}

fn es256_sign(private: &[u8], data: &[u8]) -> Result<Vec<u8>> {
	let key = SigningKey::from_pkcs8_der(private)
		.map_err(|_| failed("bad private key"))?;
	let signature: Signature = key.sign(data);
	Ok(signature.to_bytes().to_vec())
}

fn es256_verify(public: &[u8], data: &[u8], signature: &[u8]) -> bool {
	let Ok(key) = VerifyingKey::from_sec1_bytes(public) else {
		return false;
	};
	let Ok(signature) = Signature::from_slice(signature) else {
		return false;
	};
	key.verify(data, &signature).is_ok()
}

fn kek_from(kek: &[u8]) -> Result<KekAes256> {
	let kek: [u8; 32] = kek
		.try_into()
		.map_err(|_| failed("key-encryption key must be 32 bytes"))?;
	Ok(KekAes256::from(kek))
}

fn aes_gcm_encrypt(
	key: &[u8],
	plaintext: &[u8],
	aad: &[u8],
) -> Result<Vec<u8>> {
	let cipher = Aes256Gcm::new_from_slice(key)
		.map_err(|_| failed("key must be 32 bytes"))?;
	let mut nonce = [0u8; NONCE_LEN];
	OsRng.fill_bytes(&mut nonce);
	let ciphertext = cipher
		.encrypt(
			Nonce::from_slice(&nonce),
			Payload {
				msg: plaintext,
				aad,
			},
		)
		.map_err(|_| failed("encryption failed"))?;
	Ok([nonce.as_slice(), &ciphertext].concat())
}

fn aes_gcm_decrypt(key: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
	let cipher = Aes256Gcm::new_from_slice(key)
		.map_err(|_| failed("key must be 32 bytes"))?;
	if sealed.len() < NONCE_LEN {
		return Err(failed("ciphertext too short"));
	}
	let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
	cipher
		.decrypt(
			Nonce::from_slice(nonce),
			Payload {
				msg: ciphertext,
				aad,
			},
		)
		.map_err(|_| failed("decryption failed"))
}
