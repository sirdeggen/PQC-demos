# Vendored SPHINCSWallet template

- `SPHINCSWallet.artifact.js` holds the compiled locking script of the Rúnar
  `SPHINCSWallet` example (`examples/ts/sphincs-wallet/SPHINCSWallet.runar.ts`)
  at commit `f906b348a244c953f98212ce98e3515813afa278`. The two constructor
  slots are OP_0 placeholders at byte offsets 2 and 9. The bytes equal
  `conformance/tests/sphincs-wallet/expected-script.hex` at that commit.
- `slh-dsa.js` is the built output of Rúnar
  `packages/runar-testing/src/crypto/slh-dsa.ts` at the same commit. It signs
  with the FIPS 205 internal interface, which the Rúnar verifier checks.
- `SPHINCSWallet.js` is the lock and unlock template for this demo. It uses
  `../bsv-templates-post-quantum-wallet/signing-context.js` for the BIP-143
  preimage.

`SPHINCSWallet.artifact.js` and `slh-dsa.js` are Rúnar files under the MIT
licence in `LICENSE`. `SPHINCSWallet.js` is adapted from the ts-stack template
in `../bsv-templates-post-quantum-wallet/`, under the licences in that folder.
