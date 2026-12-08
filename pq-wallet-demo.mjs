#!/usr/bin/env node
// Lock satoshis in a PostQuantumWallet
// (ECDSA + WOTS+) output with a BRC-100 wallet through WalletClient, then
// spend that output.
//
//   node pq-wallet-demo.mjs selftest            offline, no wallet, no funds
//   node pq-wallet-demo.mjs lock [--sats 1000]  creates the PQ output on chain
//   node pq-wallet-demo.mjs status              prints the saved state
//   node pq-wallet-demo.mjs unlock              spends the PQ output back to the wallet
//
// Options: --state <file> (default ./pq-wallet-state.json), --substrate <auto|json-api|...>,
//          --originator <domain> (default localhost), --allow-testnet.
//
// Key material: the ECDSA key and the two WOTS+ seeds come from the wallet
// (getPublicKey / createSignature / createHmac) under one protocol ID and one
// key ID. The state file holds the key ID, so the wallet can re-derive both keys.
// No secret goes into the state file.
//
// WOTS+ is a ONE-TIME signature. This script signs one transaction per key ID.
// If `unlock` fails after the WOTS+ signature, it resubmits the SAME signed
// spend. It never signs a second, different transaction with the same key.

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
import {
  PostQuantumWallet,
  wotsPlusPublicKey,
  wotsPlusSign
} from './vendor/bsv-templates-post-quantum-wallet/PostQuantumWallet.js'

const HERE = dirname(fileURLToPath(import.meta.url))
const PROTOCOL_ID = [2, 'post quantum wallet demo']
const BASKET = 'post quantum wallet demo'

// ---------------------------------------------------------------- arguments

const argv = process.argv.slice(2)
const command = argv[0]
function option(name, fallback) {
  const i = argv.indexOf(`--${name}`)
  return i === -1 ? fallback : argv[i + 1]
}
const flag = name => argv.includes(`--${name}`)
const STATE_FILE = resolve(option('state', resolve(HERE, 'pq-wallet-state.json')))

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

/** Derives the ECDSA public key and the WOTS+ key from the wallet for one key ID. */
async function deriveKeys(wallet, keyID) {
  const { publicKey } = await wallet.getPublicKey({
    protocolID: PROTOCOL_ID,
    keyID,
    counterparty: 'self'
  })
  const ecdsaPublicKey = Utils.toArray(publicKey, 'hex')
  // The two WOTS+ seeds are wallet HMACs: secret, 32 bytes, and repeatable.
  const hmac = async label =>
    (
      await wallet.createHmac({
        data: Utils.toArray(`wots+ ${label}`, 'utf8'),
        protocolID: PROTOCOL_ID,
        keyID,
        counterparty: 'self'
      })
    ).hmac
  const wotsSeed = await hmac('seed')
  const wotsPubSeed = await hmac('public seed')
  const wotsPublicKey = wotsPlusPublicKey(wotsSeed, wotsPubSeed)
  return { ecdsaPublicKey, wotsSeed, wotsPubSeed, wotsPublicKey }
}

function lockingScriptFor(keys) {
  return new PostQuantumWallet().lock(
    Hash.hash160(keys.ecdsaPublicKey),
    PostQuantumWallet.wotsPublicKeyHash(keys.wotsPublicKey)
  )
}

/**
 * Builds the unlocking script for one input. The ECDSA signature comes from the
 * wallet (hashToDirectlySign). `onWotsMessage` runs before the WOTS+ key signs,
 * so the caller can persist the message and refuse a different one.
 */
async function buildUnlockingScript({ wallet, keyID, keys, tx, inputIndex, sourceSatoshis, lockingScript, onWotsMessage }) {
  const unlocker = new PostQuantumWallet().unlock({
    ecdsaPublicKey: keys.ecdsaPublicKey,
    wotsPublicKey: keys.wotsPublicKey,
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
    signWots: async message => {
      await onWotsMessage(Utils.toHex(Array.from(message)))
      return wotsPlusSign(message, keys.wotsSeed, keys.wotsPubSeed)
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
  spending.addOutput({ lockingScript: LockingScript.fromHex(opReturn('PQ selftest')), satoshis: 0 })
  spending.addOutput({ lockingScript: new LockingScript([{ op: OP.OP_TRUE }]), satoshis: 900 })

  let wotsMessage
  const unlockingScript = await buildUnlockingScript({
    wallet,
    keyID,
    keys,
    tx: spending,
    inputIndex: 1,
    sourceSatoshis,
    lockingScript,
    onWotsMessage: async hex => {
      wotsMessage = hex
    }
  })
  console.log(`Unlocking script: ${unlockingScript.toBinary().length} bytes (max ${PostQuantumWallet.maxUnlockingScriptLength})`)
  console.log(`WOTS+ signed message (ECDSA checksig bytes): ${wotsMessage}`)
  validateInput(spending, 1, source.id('hex'), 0, sourceSatoshis, lockingScript, unlockingScript)
  console.log('Spend validates in the SDK interpreter.')

  // Negative check: a changed output must make the same unlocking script fail.
  spending.outputs[1].satoshis = 899
  let rejected = false
  try {
    validateInput(spending, 1, source.id('hex'), 0, sourceSatoshis, lockingScript, unlockingScript)
  } catch {
    rejected = true
  }
  if (!rejected) throw new Error('A tampered transaction validated. Stop.')
  console.log('A tampered transaction is rejected. Selftest passed.')
}

async function lock() {
  const existing = readState()
  if (existing && !existing.spentTxid) {
    throw new Error(`${STATE_FILE} holds an unspent PQ output. Run unlock first, or pass --state <new file>.`)
  }
  const satoshis = Number(option('sats', '1000'))
  if (!Number.isSafeInteger(satoshis) || satoshis < 1) throw new Error('--sats must be a positive integer')

  const { wallet, network } = await connectWallet()
  const keyID = `pq-${new Date().toISOString().slice(0, 10)}-${randomBytes(6).toString('hex')}`
  const keys = await deriveKeys(wallet, keyID)
  const lockingScript = lockingScriptFor(keys)
  const lockingScriptHex = lockingScript.toHex()

  // Save the key ID before the funds move, so the keys can always be re-derived.
  const state = {
    network,
    protocolID: PROTOCOL_ID,
    keyID,
    ecdsaPublicKey: Utils.toHex(keys.ecdsaPublicKey),
    wotsPublicKey: Utils.toHex(keys.wotsPublicKey),
    satoshis,
    createdAt: new Date().toISOString()
  }
  writeState(state)
  console.log(`Key ID ${keyID} saved to ${STATE_FILE}`)
  console.log(`Locking script: ${lockingScript.toBinary().length} bytes`)

  const result = await wallet.createAction({
    description: 'Lock to post quantum wallet',
    outputs: [
      {
        lockingScript: lockingScriptHex,
        satoshis,
        outputDescription: 'PQ ECDSA + WOTS+ output',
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

  // A WOTS+ signature exists: resubmit the same spend, never sign again.
  if (state.spend) {
    console.log('A signed spend exists for this key. Resubmitting it unchanged.')
    return await submitSpend(wallet, state)
  }

  const keys = await deriveKeys(wallet, state.keyID)
  if (Utils.toHex(keys.wotsPublicKey) !== state.wotsPublicKey || Utils.toHex(keys.ecdsaPublicKey) !== state.ecdsaPublicKey) {
    throw new Error('This wallet derives different keys for the saved key ID. Use the wallet that locked the output.')
  }
  const lockTx = Transaction.fromAtomicBEEF(Utils.toArray(state.lockBeef, 'hex'))
  const lockingScript = lockTx.outputs[state.vout].lockingScript
  const sourceSatoshis = lockTx.outputs[state.vout].satoshis

  const created = await wallet.createAction({
    description: 'Spend post quantum wallet output',
    inputBEEF: Utils.toArray(state.lockBeef, 'hex'),
    inputs: [
      {
        outpoint: `${state.txid}.${state.vout}`,
        unlockingScriptLength: PostQuantumWallet.maxUnlockingScriptLength,
        inputDescription: 'PQ ECDSA + WOTS+ input'
      }
    ],
    outputs: [
      {
        lockingScript: opReturn('Spent with an ECDSA + WOTS+ signature'),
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
    lockingScript,
    onWotsMessage: async hex => {
      if (state.wotsMessage && state.wotsMessage !== hex) {
        throw new Error('This WOTS+ key already signed a different message. Refusing.')
      }
      state.wotsMessage = hex
      writeState(state)
    }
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
    console.error('signAction failed. The WOTS+ key already signed this spend.')
    console.error('Run unlock again to resubmit the same bytes. Do NOT delete the state file to re-sign.')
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
  const { lockBeef, ...rest } = state
  console.log(JSON.stringify({ ...rest, lockBeef: lockBeef ? `${lockBeef.length / 2} bytes` : undefined }, null, 2))
}

const commands = { selftest, lock, unlock, status }
if (!commands[command]) {
  console.log('Usage: node pq-wallet-demo.mjs <selftest|lock|unlock|status> [--sats N] [--state file] [--substrate auto] [--originator localhost] [--allow-testnet]')
  process.exit(1)
}
try {
  await commands[command]()
} catch (error) {
  console.error(`Error: ${error.message}`)
  process.exit(1)
}
