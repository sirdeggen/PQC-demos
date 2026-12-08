import { PQ_WALLET_TEMPLATE_BASE64, PQ_WALLET_TEMPLATE_BYTE_LENGTH } from "./PostQuantumWallet.artifact.js";
import { boundPreimage, resolveBoundSource } from "./signing-context.js";
import { WOTS_PLUS_CHAIN_COUNT, WOTS_PLUS_PUBLIC_KEY_LENGTH, WOTS_PLUS_SIGNATURE_LENGTH, wotsPlusPublicKey, wotsPlusSign, wotsPlusVerify } from "./WotsPlus.js";
import { toArray, toHex } from "@bsv/sdk/primitives/utils";
import { LockingScript, UnlockingScript } from "@bsv/sdk/script";
import { hash160, hash256, sha256 } from "@bsv/sdk/primitives/Hash";
import { BigNumber, Curve, ECDSA, Point, Signature, TransactionSignature } from "@bsv/sdk/primitives";
// src/PostQuantumWallet.ts
const SIGHASH_ALL_FORKID = TransactionSignature.SIGHASH_ALL | TransactionSignature.SIGHASH_FORKID;
const HASH_LENGTH = 20;
const BAKED_SCRIPT_BYTE_LENGTH = PQ_WALLET_TEMPLATE_BYTE_LENGTH + 40;
const BAKED_WOTS_SLOT_OFFSET = 29;
const MAX_UNLOCKING_SCRIPT_LENGTH = 3 + WOTS_PLUS_SIGNATURE_LENGTH + 1 + 64 + 1 + 73 + 1 + 33;
const CURVE_ORDER = new Curve().n;
const HALF_CURVE_ORDER = CURVE_ORDER.ushrn(1);
let templateBytes;
/**
* Hybrid ECDSA + WOTS+ output from the Runar PostQuantumWallet contract.
*
* The locking script commits to HASH160 of a compressed secp256k1 public key
* and HASH160 of a 64-byte WOTS+ public key. A spend needs an ECDSA signature
* over the transaction and a WOTS+ signature over that exact ECDSA signature.
* The script is the precompiled contract with the two hashes substituted, so
* no compiler runs at use time.
*
* Each output must use its own WOTS+ key, and each key must sign once.
*/
var PostQuantumWallet = class PostQuantumWallet {
	static compiledTemplateByteLength = PQ_WALLET_TEMPLATE_BYTE_LENGTH;
	static lockingScriptByteLength = BAKED_SCRIPT_BYTE_LENGTH;
	static maxUnlockingScriptLength = MAX_UNLOCKING_SCRIPT_LENGTH;
	static sighashType = SIGHASH_ALL_FORKID;
	/** HASH160 of a 64-byte WOTS+ public key, as `lock` takes it. */
	static wotsPublicKeyHash(wotsPublicKey) {
		return hash160(toBytes(wotsPublicKey, "WOTS+ public key", 64));
	}
	/**
	* Builds the locking script synchronously.
	*
	* @param ecdsaPublicKeyHash HASH160 of the 33-byte compressed secp256k1 public key.
	* @param wotsPublicKeyHash HASH160 of the 64-byte WOTS+ public key.
	*/
	lock(ecdsaPublicKeyHash, wotsPublicKeyHash) {
		const ecdsaHash = toBytes(ecdsaPublicKeyHash, "ECDSA public key hash", HASH_LENGTH);
		const wotsHash = toBytes(wotsPublicKeyHash, "WOTS+ public key hash", HASH_LENGTH);
		const template = loadTemplateBytes();
		const output = new Uint8Array(BAKED_SCRIPT_BYTE_LENGTH);
		let sourceOffset = 0;
		let outputOffset = 0;
		for (const [slotOffset, value] of [[2, ecdsaHash], [9, wotsHash]]) {
			output.set(template.subarray(sourceOffset, slotOffset), outputOffset);
			outputOffset += slotOffset - sourceOffset;
			output[outputOffset++] = HASH_LENGTH;
			output.set(value, outputOffset);
			outputOffset += HASH_LENGTH;
			sourceOffset = slotOffset + 1;
		}
		output.set(template.subarray(sourceOffset), outputOffset);
		return new LockingScript([], output, void 0, false);
	}
	/**
	* Reads the two commitments from a locking script of this template.
	* Throws if the script is not this template.
	*/
	static decode(lockingScript) {
		const bytes = validateLockingScript(lockingScript);
		return {
			ecdsaPublicKeyHash: Array.from(bytes.subarray(3, 23)),
			wotsPublicKeyHash: Array.from(bytes.subarray(30, 50))
		};
	}
	/** True if `lockingScript` is this template with any two commitments. */
	static isPostQuantumWallet(lockingScript) {
		try {
			validateLockingScript(lockingScript);
			return true;
		} catch {
			return false;
		}
	}
	/**
	* Assembles the unlocking script from finished signatures. It checks every
	* length, checks the WOTS+ signature over `ecdsaSignature`, and pushes the
	* same bytes that the WOTS+ check used.
	*/
	static unlockingScript(parts) {
		const ecdsaSignature = toBytes(parts.ecdsaSignature, "ECDSA signature");
		if (ecdsaSignature.length < 9 || ecdsaSignature.length > 73) throw new Error("ECDSA signature must be 9 to 73 bytes with its sighash byte");
		const ecdsaPublicKey = compressedPublicKey(parts.ecdsaPublicKey);
		const wotsPublicKey = toBytes(parts.wotsPublicKey, "WOTS+ public key", 64);
		const wotsSignature = toBytes(parts.wotsSignature, "WOTS+ signature", WOTS_PLUS_SIGNATURE_LENGTH);
		if (!wotsPlusVerify(ecdsaSignature, wotsSignature, wotsPublicKey)) throw new Error("WOTS+ signature does not verify over the ECDSA signature");
		return new UnlockingScript().writeBin(wotsSignature).writeBin(wotsPublicKey).writeBin(ecdsaSignature).writeBin(ecdsaPublicKey);
	}
	/**
	* The BIP-143 preimage that the ECDSA signature commits to, for callers that
	* sign one input at a time. The scope is SIGHASH_ALL | FORKID and the
	* subscript is the whole locking script. Its HASH256 is the digest to sign.
	*/
	static sighashPreimage(tx, inputIndex, sourceSatoshis, lockingScript) {
		const source = resolveBoundSource(tx, inputIndex, sourceSatoshis, lockingScript);
		validateLockingScript(source.lockingScript);
		return boundPreimage(tx, inputIndex, source, SIGHASH_ALL_FORKID);
	}
	/**
	* Turns a DER signature over HASH256(`preimage`) into the bytes that the
	* WOTS+ key must sign and the unlocking script must push: low-S DER followed
	* by the SIGHASH_ALL | FORKID byte. Throws if the signature does not verify
	* for `ecdsaPublicKey`, so a bad signer result never reaches the WOTS+ key.
	*/
	static ecdsaChecksigSignature(derSignature, preimage, ecdsaPublicKey) {
		const preimageBytes = toBytes(preimage, "sighash preimage");
		if (preimageBytes.length < 4 || !equalBytes(preimageBytes.slice(-4), [
			SIGHASH_ALL_FORKID,
			0,
			0,
			0
		])) throw new Error("Sighash preimage scope must be SIGHASH_ALL | FORKID");
		return canonicalChecksigSignature(toBytes(derSignature, "ECDSA signature"), hash256(preimageBytes), compressedPublicKey(ecdsaPublicKey));
	}
	/**
	* Returns an unlocker for one input.
	*
	* `sign` verifies the ECDSA signature before it calls `signWots`, so a
	* signer fault cannot spend the one-time key on bad bytes. One unlocker calls
	* `signWots` for one transaction digest only: a repeat call for the same
	* digest returns the first result, and a call for a different digest throws.
	* Persist the WOTS+ message before you broadcast; this guard lasts only for
	* the life of the unlocker.
	*/
	unlock(params) {
		const wotsPublicKey = toBytes(params.wotsPublicKey, "WOTS+ public key", 64);
		if ("ecdsaPrivateKey" in params) {
			const privateKey = params.ecdsaPrivateKey;
			const ecdsaPublicKey = privateKey.toPublicKey().encode(true);
			return this.unlockWith(params, wotsPublicKey, ecdsaPublicKey, async (preimage) => privateKey.sign(sha256(preimage)).toDER());
		}
		const signDigest = params.signEcdsaDigest;
		return this.unlockWith(params, wotsPublicKey, compressedPublicKey(params.ecdsaPublicKey), async (preimage) => await signDigest(Uint8Array.from(hash256(preimage))));
	}
	unlockWith(params, wotsPublicKey, ecdsaPublicKey, signPreimage) {
		let boundDigest;
		let result;
		let wotsInvoked = false;
		const build = async (digest, preimage) => {
			const ecdsaSignature = canonicalChecksigSignature(toBytes(await signPreimage(preimage), "ECDSA signature"), digest, ecdsaPublicKey);
			wotsInvoked = true;
			const wotsSignature = await params.signWots(Uint8Array.from(ecdsaSignature));
			return PostQuantumWallet.unlockingScript({
				ecdsaSignature,
				ecdsaPublicKey,
				wotsSignature,
				wotsPublicKey
			});
		};
		return {
			sign: async (tx, inputIndex) => {
				const source = resolveBoundSource(tx, inputIndex, params.sourceSatoshis, params.lockingScript);
				const { ecdsaPublicKeyHash, wotsPublicKeyHash } = PostQuantumWallet.decode(source.lockingScript);
				if (!equalBytes(hash160(ecdsaPublicKey), ecdsaPublicKeyHash)) throw new Error("ECDSA public key does not match the locking script commitment");
				if (!equalBytes(hash160(wotsPublicKey), wotsPublicKeyHash)) throw new Error("WOTS+ public key does not match the locking script commitment");
				const preimage = boundPreimage(tx, inputIndex, source, SIGHASH_ALL_FORKID);
				const digest = hash256(preimage);
				const digestHex = toHex(digest);
				if (boundDigest !== void 0 && boundDigest !== digestHex) throw new Error("This WOTS+ key is already bound to a different transaction; a second signature would break one-time security");
				if (result === void 0) {
					boundDigest = digestHex;
					const attempt = build(digest, preimage);
					result = attempt;
					attempt.catch(() => {
						if (!wotsInvoked && result === attempt) {
							boundDigest = void 0;
							result = void 0;
						}
					});
				}
				return await result;
			},
			estimateLength: async () => MAX_UNLOCKING_SCRIPT_LENGTH
		};
	}
};
/**
* Parses a DER signature, normalizes it to low-S, verifies it against the
* digest, and returns the OP_CHECKSIG bytes with SIGHASH_ALL | FORKID.
*/
function canonicalChecksigSignature(der, digest, publicKey) {
	let parsed;
	try {
		parsed = Signature.fromDER(der);
	} catch (error) {
		throw new Error("ECDSA signer must return a DER signature", { cause: error });
	}
	const s = parsed.s.cmp(HALF_CURVE_ORDER) > 0 ? CURVE_ORDER.sub(parsed.s) : parsed.s;
	const signature = new TransactionSignature(parsed.r, s, SIGHASH_ALL_FORKID);
	if (!ECDSA.verify(new BigNumber(digest), signature, Point.fromDER(publicKey))) throw new Error("ECDSA signature does not verify for the transaction digest");
	return signature.toChecksigFormat();
}
function toBytes(value, label, length) {
	const bytes = typeof value === "string" ? toArray(value, "hex") : Array.from(value);
	if (bytes.some((byte) => !Number.isInteger(byte) || byte < 0 || byte > 255)) throw new Error(`${label} must contain only bytes`);
	if (length != null && bytes.length !== length) throw new Error(`${label} must be ${length} bytes`);
	return bytes;
}
function compressedPublicKey(value) {
	const bytes = toBytes(value, "ECDSA public key", 33);
	if (bytes[0] !== 2 && bytes[0] !== 3) throw new Error("ECDSA public key must use compressed secp256k1 encoding");
	return bytes;
}
function loadTemplateBytes() {
	if (templateBytes !== void 0) return templateBytes;
	const bytes = Uint8Array.from(toArray(PQ_WALLET_TEMPLATE_BASE64, "base64"));
	if (bytes.length !== 19596) throw new Error(`PostQuantumWallet artifact length mismatch: expected ${PQ_WALLET_TEMPLATE_BYTE_LENGTH}`);
	if (toHex(sha256(bytes)) !== "505acef2e6a5ce04552c0f9e666f11185149288dec85f1c24ac151333197621d") throw new Error("PostQuantumWallet artifact checksum mismatch");
	if (bytes[2] !== 0 || bytes[9] !== 0) throw new Error("PostQuantumWallet artifact constructor slots are invalid");
	templateBytes = bytes;
	return bytes;
}
function validateLockingScript(lockingScript) {
	const bytes = lockingScript.toUint8Array();
	if (bytes.length !== BAKED_SCRIPT_BYTE_LENGTH) throw new Error(`PostQuantumWallet locking script must be ${BAKED_SCRIPT_BYTE_LENGTH} bytes`);
	const template = loadTemplateBytes();
	if (bytes[2] !== HASH_LENGTH || bytes[BAKED_WOTS_SLOT_OFFSET] !== HASH_LENGTH || !equalBytes(bytes.subarray(0, 2), template.subarray(0, 2)) || !equalBytes(bytes.subarray(23, BAKED_WOTS_SLOT_OFFSET), template.subarray(3, 9)) || !equalBytes(bytes.subarray(50), template.subarray(10))) throw new Error("PostQuantumWallet locking script structure is invalid");
	return bytes;
}
function equalBytes(left, right) {
	let difference = Number(left.length !== right.length);
	const sharedLength = Math.min(left.length, right.length);
	for (let index = 0; index < sharedLength; index++) difference |= left[index] ^ right[index];
	return difference === 0;
}
export { PostQuantumWallet, WOTS_PLUS_CHAIN_COUNT, WOTS_PLUS_PUBLIC_KEY_LENGTH, WOTS_PLUS_SIGNATURE_LENGTH, wotsPlusPublicKey, wotsPlusSign, wotsPlusVerify };

//# sourceMappingURL=PostQuantumWallet.js.map