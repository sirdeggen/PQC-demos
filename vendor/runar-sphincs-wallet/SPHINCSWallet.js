// Licence: adapted from the ts-stack PostQuantumWallet template in
// ../bsv-templates-post-quantum-wallet/, under the licences in that folder
// (LICENSE, LICENSES/). The locking script and signer it loads are Rúnar code
// under the MIT licence in ./LICENSE.
//
// Hybrid ECDSA + SLH-DSA-SHA2-128s output from the Runar SPHINCSWallet contract.
//
// The locking script commits to HASH160 of a compressed secp256k1 public key
// and HASH160 of a 32-byte SLH-DSA public key (PK.seed || PK.root). A spend
// needs an ECDSA signature over the transaction and an SLH-DSA signature over
// that exact ECDSA signature. The script is the precompiled contract with the
// two hashes substituted, so no compiler runs at use time.
//
// SLH-DSA is stateless: one key can sign many messages. The Runar verifier
// checks the FIPS 205 internal interface (slh_verify_internal): the message is
// the raw ECDSA signature, with no 0x00 || len(ctx) || ctx prefix.
import { BigNumber, Curve, ECDSA, Hash, LockingScript, Point, Signature, TransactionSignature, UnlockingScript, Utils } from '@bsv/sdk'
import { boundPreimage, resolveBoundSource } from '../bsv-templates-post-quantum-wallet/signing-context.js'
import {
  SPHINCS_WALLET_TEMPLATE_BASE64,
  SPHINCS_WALLET_TEMPLATE_BYTE_LENGTH,
  SPHINCS_WALLET_TEMPLATE_SHA256
} from './SPHINCSWallet.artifact.js'
import { SLH_SHA2_128s, slhKeygen, slhSign, slhVerify } from './slh-dsa.js'

const SIGHASH_ALL_FORKID = TransactionSignature.SIGHASH_ALL | TransactionSignature.SIGHASH_FORKID
const HASH_LENGTH = 20
const SLHDSA_N = SLH_SHA2_128s.n
export const SLHDSA_PUBLIC_KEY_LENGTH = 2 * SLHDSA_N
export const SLHDSA_SIGNATURE_LENGTH = 7856
const BAKED_SCRIPT_BYTE_LENGTH = SPHINCS_WALLET_TEMPLATE_BYTE_LENGTH + 2 * HASH_LENGTH
const BAKED_SLHDSA_SLOT_OFFSET = 29
// OP_PUSHDATA2 + sig, push + pk, push + ECDSA sig (max 73), push + pubkey.
const MAX_UNLOCKING_SCRIPT_LENGTH = 3 + SLHDSA_SIGNATURE_LENGTH + 1 + SLHDSA_PUBLIC_KEY_LENGTH + 1 + 73 + 1 + 33
const CURVE_ORDER = new Curve().n
const HALF_CURVE_ORDER = CURVE_ORDER.ushrn(1)

let templateBytes

/** Derives an SLH-DSA-SHA2-128s key pair from SK.seed, SK.prf and PK.seed (16 bytes each). */
export function slhDsaKeyPair(skSeed, skPrf, pkSeed) {
  const seed = new Uint8Array(3 * SLHDSA_N)
  seed.set(toBytes(skSeed, 'SK.seed', SLHDSA_N), 0)
  seed.set(toBytes(skPrf, 'SK.prf', SLHDSA_N), SLHDSA_N)
  seed.set(toBytes(pkSeed, 'PK.seed', SLHDSA_N), 2 * SLHDSA_N)
  const { sk, pk } = slhKeygen(SLH_SHA2_128s, seed)
  return { secretKey: sk, publicKey: Array.from(pk) }
}

export function slhDsaSign(message, secretKey) {
  return Array.from(slhSign(SLH_SHA2_128s, Uint8Array.from(message), secretKey))
}

export function slhDsaVerify(message, signature, publicKey) {
  return slhVerify(SLH_SHA2_128s, Uint8Array.from(message), Uint8Array.from(signature), Uint8Array.from(publicKey))
}

export class SPHINCSWallet {
  static compiledTemplateByteLength = SPHINCS_WALLET_TEMPLATE_BYTE_LENGTH
  static lockingScriptByteLength = BAKED_SCRIPT_BYTE_LENGTH
  static maxUnlockingScriptLength = MAX_UNLOCKING_SCRIPT_LENGTH
  static sighashType = SIGHASH_ALL_FORKID

  /** HASH160 of a 32-byte SLH-DSA public key, as `lock` takes it. */
  static slhDsaPublicKeyHash(publicKey) {
    return Hash.hash160(toBytes(publicKey, 'SLH-DSA public key', SLHDSA_PUBLIC_KEY_LENGTH))
  }

  /** Builds the locking script from the two 20-byte commitments. */
  lock(ecdsaPublicKeyHash, slhDsaPublicKeyHash) {
    const ecdsaHash = toBytes(ecdsaPublicKeyHash, 'ECDSA public key hash', HASH_LENGTH)
    const slhHash = toBytes(slhDsaPublicKeyHash, 'SLH-DSA public key hash', HASH_LENGTH)
    const template = loadTemplateBytes()
    const output = new Uint8Array(BAKED_SCRIPT_BYTE_LENGTH)
    let sourceOffset = 0
    let outputOffset = 0
    for (const [slotOffset, value] of [[2, ecdsaHash], [9, slhHash]]) {
      output.set(template.subarray(sourceOffset, slotOffset), outputOffset)
      outputOffset += slotOffset - sourceOffset
      output[outputOffset++] = HASH_LENGTH
      output.set(value, outputOffset)
      outputOffset += HASH_LENGTH
      sourceOffset = slotOffset + 1
    }
    output.set(template.subarray(sourceOffset), outputOffset)
    return new LockingScript([], output, undefined, false)
  }

  /** Reads the two commitments. Throws if the script is not this template. */
  static decode(lockingScript) {
    const bytes = validateLockingScript(lockingScript)
    return {
      ecdsaPublicKeyHash: Array.from(bytes.subarray(3, 23)),
      slhDsaPublicKeyHash: Array.from(bytes.subarray(30, 50))
    }
  }

  /**
   * Assembles the unlocking script from finished signatures. It checks every
   * length and checks the SLH-DSA signature over `ecdsaSignature`.
   */
  static unlockingScript({ ecdsaSignature, ecdsaPublicKey, slhDsaSignature, slhDsaPublicKey }) {
    const sig = toBytes(ecdsaSignature, 'ECDSA signature')
    if (sig.length < 9 || sig.length > 73) throw new Error('ECDSA signature must be 9 to 73 bytes with its sighash byte')
    const pub = compressedPublicKey(ecdsaPublicKey)
    const slhPub = toBytes(slhDsaPublicKey, 'SLH-DSA public key', SLHDSA_PUBLIC_KEY_LENGTH)
    const slhSig = toBytes(slhDsaSignature, 'SLH-DSA signature', SLHDSA_SIGNATURE_LENGTH)
    if (!slhDsaVerify(sig, slhSig, slhPub)) throw new Error('SLH-DSA signature does not verify over the ECDSA signature')
    return new UnlockingScript().writeBin(slhSig).writeBin(slhPub).writeBin(sig).writeBin(pub)
  }

  /**
   * Returns an unlocker for one input. `signEcdsaDigest` gets HASH256 of the
   * BIP-143 preimage and returns a DER signature. `signSlhDsa` gets the exact
   * checksig bytes and returns the 7,856-byte SLH-DSA signature.
   */
  unlock({ ecdsaPublicKey, slhDsaPublicKey, sourceSatoshis, lockingScript, signEcdsaDigest, signSlhDsa }) {
    const pub = compressedPublicKey(ecdsaPublicKey)
    const slhPub = toBytes(slhDsaPublicKey, 'SLH-DSA public key', SLHDSA_PUBLIC_KEY_LENGTH)
    return {
      sign: async (tx, inputIndex) => {
        const source = resolveBoundSource(tx, inputIndex, sourceSatoshis, lockingScript)
        const commitments = SPHINCSWallet.decode(source.lockingScript)
        if (!equalBytes(Hash.hash160(pub), commitments.ecdsaPublicKeyHash)) {
          throw new Error('ECDSA public key does not match the locking script commitment')
        }
        if (!equalBytes(Hash.hash160(slhPub), commitments.slhDsaPublicKeyHash)) {
          throw new Error('SLH-DSA public key does not match the locking script commitment')
        }
        const preimage = boundPreimage(tx, inputIndex, source, SIGHASH_ALL_FORKID)
        const digest = Hash.hash256(preimage)
        const der = toBytes(await signEcdsaDigest(Uint8Array.from(digest)), 'ECDSA signature')
        const ecdsaSignature = canonicalChecksigSignature(der, digest, pub)
        const slhDsaSignature = await signSlhDsa(Uint8Array.from(ecdsaSignature))
        return SPHINCSWallet.unlockingScript({ ecdsaSignature, ecdsaPublicKey: pub, slhDsaSignature, slhDsaPublicKey: slhPub })
      },
      estimateLength: async () => MAX_UNLOCKING_SCRIPT_LENGTH
    }
  }
}

/** Low-S DER over `digest`, verified, as OP_CHECKSIG bytes with SIGHASH_ALL | FORKID. */
function canonicalChecksigSignature(der, digest, publicKey) {
  let parsed
  try {
    parsed = Signature.fromDER(der)
  } catch (error) {
    throw new Error('ECDSA signer must return a DER signature', { cause: error })
  }
  const s = parsed.s.cmp(HALF_CURVE_ORDER) > 0 ? CURVE_ORDER.sub(parsed.s) : parsed.s
  const signature = new TransactionSignature(parsed.r, s, SIGHASH_ALL_FORKID)
  if (!ECDSA.verify(new BigNumber(digest), signature, Point.fromDER(publicKey))) {
    throw new Error('ECDSA signature does not verify for the transaction digest')
  }
  return signature.toChecksigFormat()
}

function toBytes(value, label, length) {
  const bytes = typeof value === 'string' ? Utils.toArray(value, 'hex') : Array.from(value)
  if (bytes.some(byte => !Number.isInteger(byte) || byte < 0 || byte > 255)) throw new Error(`${label} must contain only bytes`)
  if (length != null && bytes.length !== length) throw new Error(`${label} must be ${length} bytes`)
  return bytes
}

function compressedPublicKey(value) {
  const bytes = toBytes(value, 'ECDSA public key', 33)
  if (bytes[0] !== 2 && bytes[0] !== 3) throw new Error('ECDSA public key must use compressed secp256k1 encoding')
  return bytes
}

function loadTemplateBytes() {
  if (templateBytes !== undefined) return templateBytes
  const bytes = Uint8Array.from(Utils.toArray(SPHINCS_WALLET_TEMPLATE_BASE64, 'base64'))
  if (bytes.length !== SPHINCS_WALLET_TEMPLATE_BYTE_LENGTH) throw new Error('SPHINCSWallet artifact length mismatch')
  if (Utils.toHex(Hash.sha256(Array.from(bytes))) !== SPHINCS_WALLET_TEMPLATE_SHA256) throw new Error('SPHINCSWallet artifact checksum mismatch')
  if (bytes[2] !== 0 || bytes[9] !== 0) throw new Error('SPHINCSWallet artifact constructor slots are invalid')
  templateBytes = bytes
  return bytes
}

function validateLockingScript(lockingScript) {
  const bytes = lockingScript.toUint8Array()
  if (bytes.length !== BAKED_SCRIPT_BYTE_LENGTH) throw new Error(`SPHINCSWallet locking script must be ${BAKED_SCRIPT_BYTE_LENGTH} bytes`)
  const template = loadTemplateBytes()
  if (
    bytes[2] !== HASH_LENGTH ||
    bytes[BAKED_SLHDSA_SLOT_OFFSET] !== HASH_LENGTH ||
    !equalBytes(bytes.subarray(0, 2), template.subarray(0, 2)) ||
    !equalBytes(bytes.subarray(23, BAKED_SLHDSA_SLOT_OFFSET), template.subarray(3, 9)) ||
    !equalBytes(bytes.subarray(50), template.subarray(10))
  ) {
    throw new Error('SPHINCSWallet locking script structure is invalid')
  }
  return bytes
}

function equalBytes(left, right) {
  if (left.length !== right.length) return false
  for (let i = 0; i < left.length; i++) if (left[i] !== right[i]) return false
  return true
}
