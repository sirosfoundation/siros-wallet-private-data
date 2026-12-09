// @ts-check

/**
 * An EC key pair: PKCS#8 private key, uncompressed SEC1 public key.
 * @typedef {{ private: Uint8Array, public: Uint8Array }} WebCryptoKeyPair
 */

/**
 * Bytes WebCrypto accepts: it refuses views over a SharedArrayBuffer.
 * @typedef {Uint8Array<ArrayBuffer>} Bytes
 */

/**
 * An ECDSA signing algorithm.
 * @typedef {{ curve: Curve, hash: string }} SignAlg
 */

/**
 * An EC2 curve, with the size of x and of y in bytes.
 * @typedef {{ namedCurve: string, size: number }} Curve
 */

/**
 * An AES-GCM encryption algorithm, with its key length in bits.
 * @typedef {{ name: string, length: number }} EncryptAlg
 */

/**
 * HKDF hash algorithm.
 * @typedef {string} HkdfHash
 */

const KEY_LENGTH = 32;
const WRAPPED_KEY_LENGTH = KEY_LENGTH + 8;
const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;
const MAX_RANDOM_CHUNK = 65536;

const AES_GCM = Object.freeze({ name: 'AES-GCM', length: 256 });
const AES_KW = Object.freeze({ name: 'AES-KW', length: 256 });

/**
 * @type {Readonly<Curve>}
 */
const P384 = Object.freeze({ namedCurve: 'P-384', size: 48 });

/**
 * Keyed by IANA COSE number. Only what RustCrypto also supports, so both
 * backends accept the same set.
 * @type {ReadonlyMap<number, Curve>}
 */
const CURVES = new Map([
	[2, P384],
]);

/**
 * @type {ReadonlyMap<number, SignAlg>}
 */
const SIGN_ALGS = new Map([
	[-35, Object.freeze({ curve: P384, hash: 'SHA-384' })],
]);

/**
 * @type {ReadonlyMap<number, EncryptAlg>}
 */
const ENCRYPT_ALGS = new Map([[3, AES_GCM]]);

/**
 * @type {ReadonlyMap<number, HkdfHash>}
 */
const HKDF_HASHES = new Map([
	[-16, 'SHA-256'],
	[-43, 'SHA-384'],
]);

/**
 * Web Crypto wrapper, imported by the wasm through crypto.rs; keep the two in sync.
 */
export class WebCrypto {
	constructor() {
		if (!globalThis.crypto?.subtle) {
			throw new Error(
				'WebCrypto is unavailable: it needs a secure context (https or localhost)',
			);
		}
	}

	/**
	 * Cryptographically secure random bytes.
	 *
	 * @param {number} length
	 * @returns {Promise<Uint8Array>}
	 */
	async random(length) {
		checkCount(length, 'length');
		const out = new Uint8Array(length);

		// getRandomValues fills at most 65536 bytes per call.
		for (let offset = 0; offset < length; offset += MAX_RANDOM_CHUNK) {
			crypto.getRandomValues(out.subarray(offset, offset + MAX_RANDOM_CHUNK));
		}

		return out;
	}

	/**
	 * HKDF with hash, 32 bytes of output.
	 *
	 * @param {number} hash - COSE hash id
	 * @param {Uint8Array} ikm
	 * @param {Uint8Array} salt
	 * @param {Uint8Array} info
	 * @returns {Promise<Uint8Array>}
	 */
	async hkdf(hash, ikm, salt, info) {
		const hkdfHash = lookup(HKDF_HASHES, hash, 'hkdf hash algorithm');
		assertBytesValid(ikm, 'ikm');
		assertBytesValid(salt, 'salt');
		assertBytesValid(info, 'info');

		const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, [
			'deriveBits',
		]);

		return new Uint8Array(
			await crypto.subtle.deriveBits(
				{ name: 'HKDF', hash: hkdfHash, salt, info },
				key,
				256,
			),
		);
	}

	/**
	 * AES-GCM with a fresh 12-byte nonce.
	 *
	 * @param {number} alg IANA COSE encryption algorithm.
	 * @param {Uint8Array} key As long as the alg's key.
	 * @param {Uint8Array} plaintext
	 * @param {Uint8Array} aad
	 * @returns {Promise<Uint8Array>} nonce || ciphertext || tag.
	 */
	async encrypt(alg, key, plaintext, aad) {
		const { length } = lookup(ENCRYPT_ALGS, alg, 'encryption algorithm');
		assertBytesValid(key, 'key', length / 8);
		assertBytesValid(plaintext, 'plaintext');
		assertBytesValid(aad, 'aad');

		return seal(await aesGcmKey(key), plaintext, aad);
	}

	/**
	 * Opens what {@link WebCrypto#encrypt} sealed.
	 *
	 * @param {number} alg IANA COSE encryption algorithm.
	 * @param {Uint8Array} key As long as the alg's key.
	 * @param {Uint8Array} sealed nonce || ciphertext || tag.
	 * @param {Uint8Array} aad
	 * @returns {Promise<Uint8Array>}
	 */
	async decrypt(alg, key, sealed, aad) {
		const { length } = lookup(ENCRYPT_ALGS, alg, 'encryption algorithm');
		assertBytesValid(key, 'key', length / 8);
		assertBytesValid(sealed, 'sealed');
		assertBytesValid(aad, 'aad');

		return open(await aesGcmKey(key), sealed, aad);
	}

	/**
	 * A new key pair for key agreement.
	 *
	 * @param {number} curve IANA COSE elliptic curve.
	 * @returns {Promise<WebCryptoKeyPair>}
	 */
	async ecdhGenerate(curve) {
		const { namedCurve } = lookup(CURVES, curve, 'curve');

		return exportPair(
			await crypto.subtle.generateKey({ name: 'ECDH', namedCurve }, true, [
				'deriveBits',
			]),
		);
	}

	/**
	 * Key agreement.
	 *
	 * @param {number} curve IANA COSE elliptic curve.
	 * @param {Uint8Array} privateKey PKCS#8.
	 * @param {Uint8Array} publicKey Uncompressed SEC1.
	 * @returns {Promise<Uint8Array>} The shared secret's x coordinate.
	 */
	async ecdh(curve, privateKey, publicKey) {
		const found = lookup(CURVES, curve, 'curve');
		assertBytesValid(privateKey, 'privateKey');
		checkPublicKey(publicKey, found);

		const algorithm = { name: 'ECDH', namedCurve: found.namedCurve };
		const mine = await importPrivate(privateKey, algorithm, ['deriveBits']);
		const theirs = await importPublic(publicKey, algorithm, []);

		return new Uint8Array(
			await crypto.subtle.deriveBits(
				{ name: 'ECDH', public: theirs },
				mine,
				found.size * 8,
			),
		);
	}

	/**
	 * A new key pair for signing.
	 *
	 * @param {number} alg IANA COSE signing algorithm.
	 * @returns {Promise<WebCryptoKeyPair>}
	 */
	async signGenerate(alg) {
		const { curve } = lookup(SIGN_ALGS, alg, 'signing algorithm');

		return exportPair(
			await crypto.subtle.generateKey(
				{ name: 'ECDSA', namedCurve: curve.namedCurve },
				true,
				['sign', 'verify'],
			),
		);
	}

	/**
	 * ECDSA.
	 *
	 * @param {number} alg IANA COSE signing algorithm.
	 * @param {Uint8Array} privateKey PKCS#8.
	 * @param {Uint8Array} data
	 * @returns {Promise<Uint8Array>} r || s.
	 */
	async sign(alg, privateKey, data) {
		const { curve, hash } = lookup(SIGN_ALGS, alg, 'signing algorithm');
		assertBytesValid(privateKey, 'privateKey');
		assertBytesValid(data, 'data');

		const key = await importPrivate(
			privateKey,
			{ name: 'ECDSA', namedCurve: curve.namedCurve },
			['sign'],
		);

		return new Uint8Array(
			await crypto.subtle.sign({ name: 'ECDSA', hash }, key, data),
		);
	}

	/**
	 * Checks an ECDSA signature.
	 *
	 * Resolves false for a wrong or malformed signature; rejects only for a broken key.
	 *
	 * @param {number} alg IANA COSE signing algorithm.
	 * @param {Uint8Array} publicKey Uncompressed SEC1.
	 * @param {Uint8Array} data
	 * @param {Uint8Array} signature r || s.
	 * @returns {Promise<boolean>}
	 */
	async verify(alg, publicKey, data, signature) {
		const { curve, hash } = lookup(SIGN_ALGS, alg, 'signing algorithm');
		checkPublicKey(publicKey, curve);
		assertBytesValid(data, 'data');
		assertBytesValid(signature, 'signature');

		// Import first, so a broken key rejects even when the signature is malformed too.
		const key = await importPublic(
			publicKey,
			{ name: 'ECDSA', namedCurve: curve.namedCurve },
			['verify'],
		);
		if (signature.length !== 2 * curve.size) {
			return false;
		}

		return crypto.subtle.verify({ name: 'ECDSA', hash }, key, signature, data);
	}

	/**
	 * AES-KW (RFC 3394) of a 32-byte key under a 32-byte key-encryption key.
	 *
	 * @param {Uint8Array} kek key-encryption key.
	 * @param {Uint8Array} key key to wrap.
	 * @returns {Promise<Uint8Array>} 40 bytes.
	 */
	async wrapKey(kek, key) {
		assertBytesValid(kek, 'kek', KEY_LENGTH);
		assertBytesValid(key, 'key', KEY_LENGTH);

		const cryptoKey = await crypto.subtle.importKey(
			'raw',
			key,
			AES_GCM,
			true,
			['encrypt'],
		);

		const cryptoKek = await crypto.subtle.importKey(
			'raw',
			kek,
			AES_KW,
			false,
			['wrapKey'],
		);

		const res = await crypto.subtle.wrapKey(
			'raw',
			cryptoKey,
			cryptoKek,
			AES_KW,
		);

		return new Uint8Array(res);
	}

	/**
	 * Undoes {@link WebCrypto.wrapKey}, failing if the key-encryption key is wrong or the data was changed.
	 *
	 * @param {Uint8Array} kek key-encryption key.
	 * @param {Uint8Array} wrapped key to unwrap.
	 * @returns {Promise<Uint8Array>} 32 bytes.
	 */
	async unwrapKey(kek, wrapped) {
		assertBytesValid(kek, 'kek', KEY_LENGTH);
		assertBytesValid(wrapped, 'wrapped', WRAPPED_KEY_LENGTH);

		const cryptoKek = await crypto.subtle.importKey(
			'raw',
			kek,
			AES_KW,
			false,
			['unwrapKey'],
		);

		const key = await crypto.subtle.unwrapKey(
			'raw',
			wrapped,
			cryptoKek,
			AES_KW,
			AES_GCM,
			true,
			['encrypt'],
		);

		return new Uint8Array(await crypto.subtle.exportKey('raw', key));
	}

	/**
	 * AES-256-GCM with this device's own key, for data that never leaves it.
	 *
	 * @param {Uint8Array} _plaintext
	 * @param {Uint8Array} _aad
	 * @returns {Promise<Uint8Array>} nonce || ciphertext || tag.
	 */
	async localEncrypt(_plaintext, _aad) {
		throw new Error('not implemented');
	}

	/**
	 * Opens what {@link WebCrypto#localEncrypt} sealed.
	 *
	 * @param {Uint8Array} _sealed nonce || ciphertext || tag.
	 * @param {Uint8Array} _aad
	 * @returns {Promise<Uint8Array>}
	 */
	async localDecrypt(_sealed, _aad) {
		throw new Error('not implemented');
	}

	/**
	 * Raw DEFLATE.
	 *
	 * @param {Uint8Array} _data
	 * @returns {Promise<Uint8Array>}
	 */
	async compress(_data) {
		throw new Error('not implemented');
	}

	/**
	 * Inflates raw DEFLATE, stopping as soon as the output would pass maxBytes.
	 *
	 * @param {Uint8Array} _data
	 * @param {number} _maxBytes
	 * @returns {Promise<Uint8Array>}
	 */
	async decompress(_data, _maxBytes) {
		throw new Error('not implemented');
	}
}

/**
 * @param {unknown} value
 * @param {string} name
 * @param {number} [length] Exact length required, if any.
 * @returns {asserts value is Bytes}
 */
function assertBytesValid(value, name, length) {
	if (!(value instanceof Uint8Array)) {
		throw new TypeError(`${name} must be a Uint8Array`);
	}

	if (!(value.buffer instanceof ArrayBuffer)) {
		throw new TypeError(`${name} must not be backed by a SharedArrayBuffer`);
	}

	if (length !== undefined && value.length !== length) {
		throw new RangeError(
			`${name} must be ${length} bytes, got ${value.length}`,
		);
	}
}

/**
 * @param {unknown} value
 * @param {string} name
 * @returns {asserts value is number}
 */
function checkCount(value, name) {
	if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
		throw new RangeError(
			`${name} must be a non-negative integer, got ${value}`,
		);
	}
}

/**
 * @template T
 * @param {ReadonlyMap<number, T>} table
 * @param {unknown} id IANA COSE number.
 * @param {string} name
 * @returns {T}
 */
function lookup(table, id, name) {
	const found = typeof id === 'number' ? table.get(id) : undefined;
	if (found === undefined) {
		throw new RangeError(`unsupported ${name}: ${id}`);
	}

	return found;
}

/**
 * Only the uncompressed form is accepted, the one the core writes.
 *
 * @param {unknown} publicKey
 * @param {Curve} curve
 * @returns {asserts publicKey is Bytes}
 */
function checkPublicKey(publicKey, curve) {
	assertBytesValid(publicKey, 'publicKey', 1 + 2 * curve.size);

	if (publicKey[0] !== 0x04) {
		throw new RangeError(
			`publicKey must be an uncompressed ${curve.namedCurve} point, starting with 0x04`,
		);
	}
}

/**
 * @param {Bytes} raw 32 bytes.
 * @returns {Promise<CryptoKey>}
 */
async function aesGcmKey(raw) {
	return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, [
		'encrypt',
		'decrypt',
	]);
}

/**
 * @param {Bytes} privateKey
 * @param {EcKeyImportParams} algorithm
 * @param {KeyUsage[]} usages
 * @returns {Promise<CryptoKey>}
 */
async function importPrivate(privateKey, algorithm, usages) {
	try {
		return await crypto.subtle.importKey(
			'pkcs8',
			privateKey,
			algorithm,
			false,
			usages,
		);
	} catch (error) {
		throw new Error(
			`privateKey is not a PKCS#8 ${algorithm.namedCurve} key`,
			{ cause: error },
		);
	}
}

/**
 * @param {Bytes} publicKey
 * @param {EcKeyImportParams} algorithm
 * @param {KeyUsage[]} usages
 * @returns {Promise<CryptoKey>}
 */
async function importPublic(publicKey, algorithm, usages) {
	try {
		return await crypto.subtle.importKey(
			'raw',
			publicKey,
			algorithm,
			false,
			usages,
		);
	} catch (error) {
		throw new Error(`publicKey is not a point on ${algorithm.namedCurve}`, {
			cause: error,
		});
	}
}

/**
 * @param {CryptoKeyPair} pair
 * @returns {Promise<WebCryptoKeyPair>}
 */
async function exportPair(pair) {
	return {
		private: new Uint8Array(
			await crypto.subtle.exportKey('pkcs8', pair.privateKey),
		),
		public: new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)),
	};
}

/**
 * @param {CryptoKey} key
 * @param {Bytes} plaintext
 * @param {Bytes} aad
 * @returns {Promise<Uint8Array>}
 */
async function seal(key, plaintext, aad) {
	const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LENGTH));
	const ciphertext = new Uint8Array(
		await crypto.subtle.encrypt(
			{ name: 'AES-GCM', iv: nonce, additionalData: aad },
			key,
			plaintext,
		),
	);

	const sealed = new Uint8Array(NONCE_LENGTH + ciphertext.length);
	sealed.set(nonce);
	sealed.set(ciphertext, NONCE_LENGTH);

	return sealed;
}

/**
 * @param {CryptoKey} key
 * @param {Bytes} sealed
 * @param {Bytes} aad
 * @returns {Promise<Uint8Array>}
 */
async function open(key, sealed, aad) {
	if (sealed.length < NONCE_LENGTH + TAG_LENGTH) {
		throw new RangeError(
			`sealed must be at least ${NONCE_LENGTH + TAG_LENGTH} bytes (nonce and tag), got ${sealed.length}`,
		);
	}
	try {
		return new Uint8Array(
			await crypto.subtle.decrypt(
				{
					name: 'AES-GCM',
					iv: sealed.subarray(0, NONCE_LENGTH),
					additionalData: aad,
				},
				key,
				sealed.subarray(NONCE_LENGTH),
			),
		);
	} catch (error) {
		throw new Error(
			'decryption failed: wrong key, wrong aad or tampered data',
			{ cause: error },
		);
	}
}
