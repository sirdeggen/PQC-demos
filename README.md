# WOTS+ post-quantum output demo

This Node.js script locks satoshis in a hybrid ECDSA + WOTS+ output on BSV
mainnet, then spends that output. It uses `WalletClient` from `@bsv/sdk` with a
local BRC-100 wallet, for example BSV Desktop.

WOTS+ (Winternitz One-Time Signature Plus) is a hash-based signature. A quantum
computer does not break it, but each key can sign one message only.

## The lock

The locking script is the `PostQuantumWallet` template from
[bsv-blockchain/ts-stack#1858](https://github.com/bsv-blockchain/ts-stack/pull/1858).
It is 19,636 bytes and commits to two 20-byte hashes:

- HASH160 of a compressed secp256k1 public key
- HASH160 of a 64-byte WOTS+ public key

A spend needs an ECDSA signature over the transaction (`SIGHASH_ALL | FORKID`).
It also needs a WOTS+ signature over the exact ECDSA signature bytes. The
unlocking script is at most 2,320 bytes.

## Where the keys come from

The wallet derives all keys under protocol `[2, 'post quantum wallet demo']`, a
new key ID for each output, and `counterparty: 'self'`:

- ECDSA: `getPublicKey`, then `createSignature` with `hashToDirectlySign`.
- WOTS+ seed and public seed: two `createHmac` values. The wallet can derive
  them again from the key ID.

The state file holds the key ID and the public keys. It holds no secret.

## Run

You need Node.js 22 or later and a BRC-100 wallet on `localhost:3321` on mainnet.

```bash
npm install
```

```bash
npm run selftest
```

`selftest` runs offline with a throwaway key. It builds the lock and a spend,
then checks the spend with the SDK script interpreter. It also checks that a
changed transaction fails.

```bash
npm run lock -- --sats 1000
```

`lock` saves the key ID to `pq-wallet-state.json` before the funds move. It then
creates the output in the wallet basket `post quantum wallet demo`.

```bash
npm run unlock
```

`unlock` spends the output back to the wallet with an OP_RETURN marker. It checks
the spend locally before it calls `signAction`.

`npm run status` prints the saved state. Options: `--state <file>`,
`--substrate <auto|json-api|...>`, `--originator <domain>`, `--allow-testnet`.

## One-time key rules

- The script signs one transaction for each key ID.
- It saves the WOTS+ message and the signed unlock before `signAction`. If
  `unlock` fails after that, run it again: it sends the same bytes again.
- Do not delete the state file to sign again. Two WOTS+ signatures from one key
  let other people forge signatures.
- Use a small amount. This is a demo, not a wallet.

## Mainnet run on 2026-12-07

| Step | Transaction | Size |
| --- | --- | --- |
| Lock 1,000 sats | [269b31ff…a8d7](https://whatsonchain.com/tx/269b31ff7a1ef67c281861d86a3c8c6f59071069fef0f80a63d6fbd71240a8d7) | 19,839 bytes |
| Spend | [8f0d9b04…a1de](https://whatsonchain.com/tx/8f0d9b04c8ede9ee4c984e0af296f02e3b8aba9e0208bbe4d0546c84a744a1de) | 2,454 bytes, 2,318-byte unlock |

`runs/2026-12-07-mainnet.json` is the state file of that run.

## SLH-DSA (SPHINCS+) output

`sphincs-wallet-demo.mjs` does the same lock and spend with the Rúnar
`SPHINCSWallet` contract: ECDSA + SLH-DSA-SHA2-128s. SLH-DSA (FIPS 205, formerly
SPHINCS+) is a hash-based signature. Unlike WOTS+, one key can sign many
messages.

| | WOTS+ | SLH-DSA-SHA2-128s |
| --- | --- | --- |
| Locking script | 19,636 bytes | 188,631 bytes |
| Unlocking script | at most 2,320 bytes | at most 8,000 bytes |
| Signatures per key | 1 | many |

The wallet derives the ECDSA key and three 16-byte SLH-DSA seeds (SK.seed,
SK.prf, PK.seed) under protocol `[2, 'sphincs wallet demo']` and a new key ID.
The seeds are wallet HMACs cut to 16 bytes. Signing takes about 3 seconds.

The contract signs the raw ECDSA checksig bytes with the FIPS 205 internal
interface (`slh_sign_internal`). A signer that only offers the external
interface, which adds a `0x00 || len(ctx) || ctx` prefix, does not make a valid
signature for this script.

```bash
npm run sphincs:selftest
```

```bash
npm run sphincs:lock -- --sats 1000
```

```bash
npm run sphincs:unlock
```

`npm run sphincs:status` prints the state in `sphincs-wallet-state.json`. The
options are the same as for the WOTS+ script. If `signAction` fails,
`npm run sphincs:unlock` sends the saved spend again, and
`npm run sphincs:unlock -- --rebuild` builds and signs a new spend. If `lock`
fails before it gets a txid, run it again: it reuses the saved key ID.

The lock transaction is about 189 KB, so its fee is larger than the WOTS+ lock.
The locking script holds up to about 4,200 SHA-256 operations; the spend runs
the ones that its signature selects. The Go integration
suite in Rúnar spends this script on a regtest node. The run below spent it on
mainnet. Lock a small amount: this is a demo, not a wallet.

### Mainnet run on 2026-12-08

| Step | Transaction | Size |
| --- | --- | --- |
| Lock 1,000 sats | [a28f63fa…cf7f](https://whatsonchain.com/tx/a28f63fa5a5756eec598dd7845c8921bf5eb4155328838beee2ab63229cacf7f) | 188,836 bytes |
| Spend | [f8054eef…2a64](https://whatsonchain.com/tx/f8054eef217bcf9e598283b3dbde95e105f50629633040be69d9cd0b80b12a64) | 8,147 bytes, 7,999-byte unlock |

`runs/2026-12-08-sphincs-mainnet.json` is the state file of that run.

## Vendored template

The template is not on npm yet, so `vendor/bsv-templates-post-quantum-wallet/`
holds the built files from the pull request. `vendor/runar-sphincs-wallet/` holds the SLH-DSA template and signer from Rúnar. Its README tells you how to change
to the npm package after a release. Its licence files apply to that folder.
