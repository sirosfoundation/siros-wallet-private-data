import { describe, expect, it } from 'vitest';

import { P384, WebCrypto, lowS } from './web-crypto.js';

const ES384 = -35;
const SIZE = P384.size;
const N = BigInt(`0x${P384.order}`);

describe('sign', () => {
	it('writes low-s signatures that verify', async () => {
		const webCrypto = new WebCrypto();
		const keys = await webCrypto.signGenerate(ES384);

		// Without normalising, about half would have a high s.
		for (let i = 0; i < 100; i++) {
			const data = new Uint8Array([i]);
			const signature = await webCrypto.sign(ES384, keys.private, data);

			expect(sOf(signature) <= N / 2n, `high s for message ${i}`).toBe(true);
			expect(await webCrypto.verify(ES384, keys.public, data, signature)).toBe(
				true,
			);
		}
	});
});

describe('lowS', () => {
	/**
	 * WebCrypto accepts (r, n - s) only if n is P-384's real order, so this
	 * also checks the constant against WebCrypto itself.
	 */
	it('undoes a signature re-encoded as (r, n - s), which still verifies', async () => {
		const webCrypto = new WebCrypto();
		const keys = await webCrypto.signGenerate(ES384);
		const data = new Uint8Array([1, 2, 3]);
		const low = await webCrypto.sign(ES384, keys.private, data);
		const high = withS(low, N - sOf(low));

		expect(await webCrypto.verify(ES384, keys.public, data, high)).toBe(true);
		expect(lowS(high, P384)).toEqual(low);
	});

	it('keeps an s of exactly (n - 1) / 2', () => {
		const signature = withS(new Uint8Array(2 * SIZE).fill(7), (N - 1n) / 2n);

		expect(lowS(signature, P384)).toEqual(signature);
	});

	it('flips an s of (n + 1) / 2 to (n - 1) / 2, and keeps r', () => {
		const signature = withS(new Uint8Array(2 * SIZE).fill(7), (N + 1n) / 2n);

		const flipped = lowS(signature, P384);

		expect(sOf(flipped)).toBe((N - 1n) / 2n);
		expect(flipped.subarray(0, SIZE)).toEqual(signature.subarray(0, SIZE));
	});

	it('flips n - 1 to 1, padded to the full size', () => {
		const flipped = lowS(withS(new Uint8Array(2 * SIZE), N - 1n), P384);

		expect(flipped.length).toBe(2 * SIZE);
		expect(sOf(flipped)).toBe(1n);
	});

	it("doesn't change the signature it's given", () => {
		const signature = withS(new Uint8Array(2 * SIZE), N - 1n);
		const before = new Uint8Array(signature);

		lowS(signature, P384);

		expect(signature).toEqual(before);
	});
});

/**
 * @param {Uint8Array} signature r || s.
 * @returns {bigint}
 */
function sOf(signature) {
	return BigInt(`0x${toHex(signature.subarray(SIZE))}`);
}

/**
 * A copy of `signature` with its s replaced.
 *
 * @param {Uint8Array} signature r || s.
 * @param {bigint} s
 * @returns {Uint8Array}
 */
function withS(signature, s) {
	const out = new Uint8Array(signature);
	const hex = s.toString(16).padStart(2 * SIZE, '0');
	for (let i = 0; i < SIZE; i++) {
		out[SIZE + i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
	}
	return out;
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function toHex(bytes) {
	return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
