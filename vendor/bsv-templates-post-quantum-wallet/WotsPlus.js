import { toArray } from "@bsv/sdk/primitives/utils";
import { sha256 } from "@bsv/sdk/primitives/Hash";
// src/WotsPlus.ts
const N = 32;
const LEN = 67;
/** Number of hash chains (64 message digits and 3 checksum digits). */
const WOTS_PLUS_CHAIN_COUNT = LEN;
/** Signature length in bytes: 67 chains of 32 bytes. */
const WOTS_PLUS_SIGNATURE_LENGTH = 2144;
/** Public key length in bytes: pubSeed (32) || pkRoot (32). */
const WOTS_PLUS_PUBLIC_KEY_LENGTH = 64;
/**
* Returns the 64-byte WOTS+ public key, pubSeed || pkRoot.
*
* The 67 secret chain starts are SHA-256(seed || uint32be(i)), as in the Runar
* reference implementation. `seed` is secret. `pubSeed` is published as the
* first half of the public key.
*/
function wotsPlusPublicKey(seed, pubSeed) {
	const secretSeed = wotsPlusBytes(seed, "WOTS+ seed", N);
	const publicSeed = wotsPlusBytes(pubSeed, "WOTS+ public seed", N);
	const endpoints = [];
	for (let i = 0; i < LEN; i++) endpoints.push(...chain(secretElement(secretSeed, i), 0, 15, publicSeed, i));
	return [...publicSeed, ...sha256(endpoints)];
}
/**
* Signs `message` with the WOTS+ key that `seed` and `pubSeed` define.
* Returns the 2,144-byte signature. The message is hashed with SHA-256 first.
*
* Call this once per key. The caller must record the message before it calls
* this function and must refuse any other message for the same key.
*/
function wotsPlusSign(message, seed, pubSeed) {
	const secretSeed = wotsPlusBytes(seed, "WOTS+ seed", N);
	const publicSeed = wotsPlusBytes(pubSeed, "WOTS+ public seed", N);
	const digits = messageDigits(wotsPlusBytes(message, "WOTS+ message"));
	const signature = [];
	for (let i = 0; i < LEN; i++) signature.push(...chain(secretElement(secretSeed, i), 0, digits[i], publicSeed, i));
	return signature;
}
/** Verifies a WOTS+ signature with the same rules as the on-chain check. */
function wotsPlusVerify(message, signature, publicKey) {
	const sig = wotsPlusBytes(signature, "WOTS+ signature");
	const pk = wotsPlusBytes(publicKey, "WOTS+ public key");
	if (sig.length !== 2144 || pk.length !== 64) return false;
	const publicSeed = pk.slice(0, N);
	const digits = messageDigits(wotsPlusBytes(message, "WOTS+ message"));
	const endpoints = [];
	for (let i = 0; i < LEN; i++) {
		const element = sig.slice(i * N, (i + 1) * N);
		endpoints.push(...chain(element, digits[i], 15 - digits[i], publicSeed, i));
	}
	const root = sha256(endpoints);
	let difference = 0;
	for (let i = 0; i < N; i++) difference |= root[i] ^ pk[N + i];
	return difference === 0;
}
function wotsPlusBytes(value, label, length) {
	const bytes = typeof value === "string" ? toArray(value, "hex") : Array.from(value);
	if (bytes.some((byte) => !Number.isInteger(byte) || byte < 0 || byte > 255)) throw new Error(`${label} must contain only bytes`);
	if (length != null && bytes.length !== length) throw new Error(`${label} must be ${length} bytes`);
	return bytes;
}
function secretElement(seed, index) {
	return sha256([
		...seed,
		index >>> 24 & 255,
		index >>> 16 & 255,
		index >>> 8 & 255,
		index & 255
	]);
}
function chain(start, startStep, steps, pubSeed, chainIndex) {
	let current = start;
	for (let step = startStep; step < startStep + steps; step++) current = sha256([
		...pubSeed,
		chainIndex,
		step,
		...current
	]);
	return current;
}
function messageDigits(message) {
	const hash = sha256(message);
	const digits = [];
	for (const byte of hash) digits.push(byte >> 4, byte & 15);
	let checksum = 0;
	for (const digit of digits) checksum += 15 - digit;
	digits.push(checksum >> 8 & 15, checksum >> 4 & 15, checksum & 15);
	return digits;
}
export { WOTS_PLUS_CHAIN_COUNT, WOTS_PLUS_PUBLIC_KEY_LENGTH, WOTS_PLUS_SIGNATURE_LENGTH, wotsPlusPublicKey, wotsPlusSign, wotsPlusVerify };

//# sourceMappingURL=WotsPlus.js.map