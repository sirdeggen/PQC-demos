#!/usr/bin/env node
// Lock satoshis in a SPHINCSWallet (ECDSA + SLH-DSA-SHA2-128s) output with a
// BRC-100 wallet through WalletClient, then spend that output.
//
//   node sphincs-wallet-demo.mjs selftest            offline, no wallet, no funds
//   node sphincs-wallet-demo.mjs lock [--sats 1000]  creates the PQ output on chain
//   node sphincs-wallet-demo.mjs status              prints the saved state
//   node sphincs-wallet-demo.mjs unlock              spends the PQ output back to the wallet
//
// Options: --state <file> (default ./sphincs-wallet-state.json), --substrate <auto|json-api|...>,
//          --originator <domain> (default localhost), --allow-testnet, --rebuild (unlock only).
//
// Key material: the ECDSA key and the three SLH-DSA seeds come from the wallet
// (getPublicKey / createSignature / createHmac) under one protocol ID and one
// key ID. The state file holds the key ID, so the wallet can re-derive both keys.
// No secret goes into the state file.
//
// SLH-DSA is stateless, so a key can sign more than once. A retry after a
// failed signAction still resubmits the saved spend, so the wallet does not
// build a second transaction that spends the same output.

import { existsSync, readFileSync, writeFileSync, renameSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomBytes } from 'node:crypto'
import {
  WalletClient,
  ProtoWallet,
  PrivateKey,
  Transaction,
  LockingScript,
  UnlockingScript,
  Spend,
  Script,
  OP,
  Hash,
  Utils
} from '@bsv/sdk'
import { SPHINCSWallet, slhDsaKeyPair, slhDsaSign } from './vendor/runar-sphincs-wallet/SPHINCSWallet.js'

const HERE = dirname(fileURLToPath(import.meta.url))
const PROTOCOL_ID = [2, 'sphincs wallet demo']
const BASKET = 'sphincs wallet demo'

// ---------------------------------------------------------------- arguments

const argv = process.argv.slice(2)
const command = argv[0]
function option(name, fallback) {
  const i = argv.indexOf(`--${name}`)
  return i === -1 ? fallback : argv[i + 1]
}
const flag = name => argv.includes(`--${name}`)
const STATE_FILE = resolve(option('state', resolve(HERE, 'sphincs-wallet-state.json')))

// ---------------------------------------------------------------- state file

function readState() {
  return existsSync(STATE_FILE) ? JSON.parse(readFileSync(STATE_FILE, 'utf8')) : undefined
}
function writeState(state) {
  const tmp = `${STATE_FILE}.tmp`
  writeFileSync(tmp, JSON.stringify(state, null, 2) + '\n')
  renameSync(tmp, STATE_FILE)
}

// ---------------------------------------------------------------- keys

/** Derives the ECDSA public key and the SLH-DSA key pair from the wallet for one key ID. */
async function deriveKeys(wallet, keyID) {
  const { publicKey } = await wallet.getPublicKey({
    protocolID: PROTOCOL_ID,
    keyID,
    counterparty: 'self'
  })
  const ecdsaPublicKey = Utils.toArray(publicKey, 'hex')
  // The SLH-DSA seeds are wallet HMACs (secret, repeatable), cut to n = 16 bytes.
  const hmac = async label =>
    (
      await wallet.createHmac({
        data: Utils.toArray(`slh-dsa ${label}`, 'utf8'),
        protocolID: PROTOCOL_ID,
        keyID,
        counterparty: 'self'
      })
    ).hmac.slice(0, 16)
  const { secretKey, publicKey: slhDsaPublicKey } = slhDsaKeyPair(
    await hmac('sk seed'),
    await hmac('sk prf'),
    await hmac('pk seed')
  )
  return { ecdsaPublicKey, slhDsaSecretKey: secretKey, slhDsaPublicKey }
}

function lockingScriptFor(keys) {
  return new SPHINCSWallet().lock(
    Hash.hash160(keys.ecdsaPublicKey),
    SPHINCSWallet.slhDsaPublicKeyHash(keys.slhDsaPublicKey)
  )
}

/** Builds the unlocking script for one input. The ECDSA signature comes from the wallet. */
async function buildUnlockingScript({ wallet, keyID, keys, tx, inputIndex, sourceSatoshis, lockingScript }) {
  const unlocker = new SPHINCSWallet().unlock({
    ecdsaPublicKey: keys.ecdsaPublicKey,
    slhDsaPublicKey: keys.slhDsaPublicKey,
    sourceSatoshis,
    lockingScript,
    signEcdsaDigest: async digest =>
      (
        await wallet.createSignature({
          hashToDirectlySign: Array.from(digest),
          protocolID: PROTOCOL_ID,
          keyID,
          counterparty: 'self'
        })
      ).signature,
    signSlhDsa: async message => {
      console.log(`SLH-DSA signs the ECDSA checksig bytes: ${Utils.toHex(Array.from(message))}`)
      return slhDsaSign(message, keys.slhDsaSecretKey)
    }
  })
  return await unlocker.sign(tx, inputIndex)
}

/** Runs the SDK script interpreter on one input of `tx`. Throws on failure. */
function validateInput(tx, inputIndex, sourceTXID, sourceOutputIndex, sourceSatoshis, lockingScript, unlockingScript) {
  const input = tx.inputs[inputIndex]
  const otherInputs = tx.inputs.filter((_, i) => i !== inputIndex)
  const spend = new Spend({
    sourceTXID,
    sourceOutputIndex,
    sourceSatoshis,
    lockingScript,
    transactionVersion: tx.version,
    otherInputs,
    outputs: tx.outputs,
    unlockingScript,
    inputIndex,
    inputSequence: input.sequence ?? 0xffffffff,
    lockTime: tx.lockTime
  })
  if (!spend.validate()) throw new Error('Script interpreter rejected the spend')
}

function opReturn(text) {
  return new Script([
    { op: OP.OP_FALSE },
    { op: OP.OP_RETURN },
    { op: text.length, data: Utils.toArray(text, 'utf8') }
  ]).toHex()
}

// ---------------------------------------------------------------- wallet

async function connectWallet() {
  const wallet = new WalletClient(option('substrate', 'auto'), option('originator', 'localhost'))
  const { network } = await wallet.getNetwork({})
  console.log(`Wallet network: ${network}`)
  if (network !== 'mainnet' && !flag('allow-testnet')) {
    throw new Error(`Wallet is on ${network}. Pass --allow-testnet to continue.`)
  }
  return { wallet, network }
}

// ---------------------------------------------------------------- commands

async function selftest() {
  // Same derivation and signing code as the live path, with a throwaway ProtoWallet.
  const wallet = new ProtoWallet(PrivateKey.fromRandom())
  const keyID = `selftest ${Date.now()}`
  const keys = await deriveKeys(wallet, keyID)
  const lockingScript = lockingScriptFor(keys)
  console.log(`Locking script: ${lockingScript.toBinary().length} bytes`)

  const sourceSatoshis = 1000
  const source = new Transaction()
  source.addInput({
    sourceTXID: '00'.repeat(32),
    sourceOutputIndex: 0,
    unlockingScript: new UnlockingScript(),
    sequence: 0xffffffff
  })
  source.addOutput({ lockingScript, satoshis: sourceSatoshis })

  const spending = new Transaction()
  // A second, unrelated input checks that the preimage covers other inputs.
  spending.addInput({
    sourceTXID: 'ab'.repeat(32),
    sourceOutputIndex: 3,
    unlockingScript: new UnlockingScript(),
    sequence: 0xffffffff
  })
  spending.addInput({ sourceTransaction: source, sourceOutputIndex: 0, sequence: 0xffffffff })
  spending.addOutput({ lockingScript: LockingScript.fromHex(opReturn('SPHINCS selftest')), satoshis: 0 })
  spending.addOutput({ lockingScript: new LockingScript([{ op: OP.OP_TRUE }]), satoshis: 900 })

  const started = Date.now()
  const unlockingScript = await buildUnlockingScript({
    wallet,
    keyID,
    keys,
    tx: spending,
    inputIndex: 1,
    sourceSatoshis,
    lockingScript
  })
  console.log(
    `Unlocking script: ${unlockingScript.toBinary().length} bytes (max ${SPHINCSWallet.maxUnlockingScriptLength}), signed in ${Date.now() - started} ms`
  )
  validateInput(spending, 1, source.id('hex'), 0, sourceSatoshis, lockingScript, unlockingScript)
  console.log('Spend validates in the SDK interpreter.')

  // Negative check 1: a changed output must make the same unlocking script fail.
  spending.outputs[1].satoshis = 899
  expectReject(() => validateInput(spending, 1, source.id('hex'), 0, sourceSatoshis, lockingScript, unlockingScript), 'A tampered transaction')
  spending.outputs[1].satoshis = 900

  // Negative check 2: one flipped byte in the SLH-DSA signature must fail.
  const bytes = unlockingScript.toBinary()
  bytes[3 + 100] ^= 0xff
  expectReject(
    () => validateInput(spending, 1, source.id('hex'), 0, sourceSatoshis, lockingScript, UnlockingScript.fromBinary(bytes)),
    'A tampered SLH-DSA signature'
  )
  console.log('Selftest passed.')
}

function expectReject(run, label) {
  let rejected = false
  try {
    run()
  } catch {
    rejected = true
  }
  if (!rejected) throw new Error(`${label} validated. Stop.`)
  console.log(`${label} is rejected.`)
}

async function lock() {
  const existing = readState()
  if (existing?.txid && !existing.spentTxid) {
    throw new Error(`${STATE_FILE} holds an unspent PQ output. Run unlock first, or pass --state <new file>.`)
  }
  // A saved key ID with no txid means an earlier createAction failed: reuse that key ID.
  const retryKeyID = existing && !existing.txid ? existing.keyID : undefined
  const satoshis = Number(option('sats', '1000'))
  if (!Number.isSafeInteger(satoshis) || satoshis < 1) throw new Error('--sats must be a positive integer')

  const { wallet, network } = await connectWallet()
  const keyID = retryKeyID ?? `sphincs-${new Date().toISOString().slice(0, 10)}-${randomBytes(6).toString('hex')}`
  if (retryKeyID) console.log(`Reusing key ID ${keyID} from an earlier lock that did not complete.`)
  const keys = await deriveKeys(wallet, keyID)
  const lockingScript = lockingScriptFor(keys)
  const lockingScriptHex = lockingScript.toHex()

  // Save the key ID before the funds move, so the keys can always be re-derived.
  const state = {
    network,
    protocolID: PROTOCOL_ID,
    keyID,
    ecdsaPublicKey: Utils.toHex(keys.ecdsaPublicKey),
    slhDsaPublicKey: Utils.toHex(keys.slhDsaPublicKey),
    satoshis,
    createdAt: new Date().toISOString()
  }
  writeState(state)
  console.log(`Key ID ${keyID} saved to ${STATE_FILE}`)
  console.log(`Locking script: ${lockingScript.toBinary().length} bytes`)

  const result = await wallet.createAction({
    description: 'Lock to SPHINCS wallet',
    outputs: [
      {
        lockingScript: lockingScriptHex,
        satoshis,
        outputDescription: 'PQ ECDSA + SLH-DSA output',
        basket: BASKET,
        customInstructions: JSON.stringify({ protocolID: PROTOCOL_ID, keyID })
      }
    ],
    options: { randomizeOutputs: false, acceptDelayedBroadcast: false }
  })
  if (!result.txid || !result.tx) throw new Error(`createAction returned no txid/tx: ${JSON.stringify(result)}`)

  const tx = Transaction.fromAtomicBEEF(result.tx)
  const vout = tx.outputs.findIndex(o => o.lockingScript.toHex() === lockingScriptHex)
  if (vout === -1) throw new Error('The PQ output is not in the returned transaction')

  Object.assign(state, {
    txid: result.txid,
    vout,
    lockBeef: Utils.toHex(result.tx),
    sendWithResults: result.sendWithResults
  })
  writeState(state)
  console.log(`Locked ${satoshis} sats at ${result.txid}.${vout}`)
  console.log(`https://whatsonchain.com/tx/${result.txid}`)
  if (result.sendWithResults) console.log('Broadcast:', JSON.stringify(result.sendWithResults))
}

async function unlock() {
  const state = readState()
  if (!state?.txid) throw new Error(`No locked output in ${STATE_FILE}. Run lock first.`)
  if (state.spentTxid) throw new Error(`Already spent in ${state.spentTxid}`)
  const { wallet } = await connectWallet()

  // A signed spend exists: resubmit it, so the wallet keeps one spend of the output.
  // SLH-DSA can sign again, so --rebuild drops the saved spend and builds a new one.
  if (state.spend && flag('rebuild')) {
    console.log('Dropping the saved spend. Building a new one.')
    delete state.spend
    writeState(state)
  }
  if (state.spend) {
    console.log('A signed spend exists for this output. Resubmitting it unchanged.')
    return await submitSpend(wallet, state)
  }

  const keys = await deriveKeys(wallet, state.keyID)
  if (Utils.toHex(keys.slhDsaPublicKey) !== state.slhDsaPublicKey || Utils.toHex(keys.ecdsaPublicKey) !== state.ecdsaPublicKey) {
    throw new Error('This wallet derives different keys for the saved key ID. Use the wallet that locked the output.')
  }
  const lockTx = Transaction.fromAtomicBEEF(Utils.toArray(state.lockBeef, 'hex'))
  const lockingScript = lockTx.outputs[state.vout].lockingScript
  const sourceSatoshis = lockTx.outputs[state.vout].satoshis

  const created = await wallet.createAction({
    description: 'Spend SPHINCS wallet output',
    inputBEEF: Utils.toArray(state.lockBeef, 'hex'),
    inputs: [
      {
        outpoint: `${state.txid}.${state.vout}`,
        unlockingScriptLength: SPHINCSWallet.maxUnlockingScriptLength,
        inputDescription: 'PQ ECDSA + SLH-DSA input'
      }
    ],
    outputs: [
      {
        lockingScript: opReturn('Spent with an ECDSA + SLH-DSA-SHA2-128s signature'),
        satoshis: 0,
        outputDescription: 'PQ spend marker'
      }
    ],
    options: { randomizeOutputs: false, acceptDelayedBroadcast: false }
  })
  const signable = created.signableTransaction
  if (!signable) throw new Error(`createAction returned no signableTransaction: ${JSON.stringify(created)}`)

  const tx = Transaction.fromAtomicBEEF(signable.tx)
  const inputIndex = tx.inputs.findIndex(
    i => (i.sourceTXID ?? i.sourceTransaction?.id('hex')) === state.txid && i.sourceOutputIndex === state.vout
  )
  if (inputIndex === -1) throw new Error('The PQ input is not in the signable transaction')
  console.log(`Signable transaction: ${tx.inputs.length} inputs, ${tx.outputs.length} outputs, PQ input #${inputIndex}`)

  const unlockingScript = await buildUnlockingScript({
    wallet,
    keyID: state.keyID,
    keys,
    tx,
    inputIndex,
    sourceSatoshis,
    lockingScript
  })
  validateInput(tx, inputIndex, state.txid, state.vout, sourceSatoshis, lockingScript, unlockingScript)
  console.log(`Unlocking script: ${unlockingScript.toBinary().length} bytes. It validates locally.`)

  // Persist before signAction, so a retry resubmits these exact bytes.
  state.spend = { reference: signable.reference, inputIndex, unlockingScript: unlockingScript.toHex() }
  writeState(state)
  return await submitSpend(wallet, state)
}

async function submitSpend(wallet, state) {
  let signed
  try {
    signed = await wallet.signAction({
      reference: state.spend.reference,
      spends: { [state.spend.inputIndex]: { unlockingScript: state.spend.unlockingScript } },
      options: { acceptDelayedBroadcast: false }
    })
  } catch (error) {
    console.error('signAction failed. Run unlock again to resubmit the same bytes, or unlock --rebuild to build a new spend.')
    throw error
  }
  state.spentTxid = signed.txid
  state.sendWithResults = signed.sendWithResults
  writeState(state)
  console.log(`Spent the PQ output in ${signed.txid}`)
  console.log(`https://whatsonchain.com/tx/${signed.txid}`)
  if (signed.sendWithResults) console.log('Broadcast:', JSON.stringify(signed.sendWithResults))
}

function status() {
  const state = readState()
  if (!state) return console.log(`No state in ${STATE_FILE}`)
  const { lockBeef, spend, ...rest } = state
  console.log(
    JSON.stringify(
      {
        ...rest,
        lockBeef: lockBeef ? `${lockBeef.length / 2} bytes` : undefined,
        spend: spend ? { ...spend, unlockingScript: `${spend.unlockingScript.length / 2} bytes` } : undefined
      },
      null,
      2
    )
  )
}

const commands = { selftest, lock, unlock, status }
if (!commands[command]) {
  console.log('Usage: node sphincs-wallet-demo.mjs <selftest|lock|unlock|status> [--sats N] [--state file] [--substrate auto] [--originator localhost] [--allow-testnet] [--rebuild]')
  process.exit(1)
}
try {
  await commands[command]()
} catch (error) {
  console.error(`Error: ${error.message}`)
  process.exit(1)
}
