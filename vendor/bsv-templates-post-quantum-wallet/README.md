# Vendored PostQuantumWallet template

These files are the built ESM output of `@bsv/templates/PostQuantumWallet.ts`
from [bsv-blockchain/ts-stack#1858](https://github.com/bsv-blockchain/ts-stack/pull/1858),
at commit `34e7aeb41875a0f3573ee239c0bd852153743808`.

The subpath is not on npm yet. When a `@bsv/templates` release includes it,
delete this folder, add `@bsv/templates` to `package.json`, and change the import
in `pq-wallet-demo.mjs` to `@bsv/templates/PostQuantumWallet.ts`.

The licence files in this folder apply to the files in this folder. The locking
script template comes from the Runar `PostQuantumWallet` contract; see
`THIRD_PARTY_NOTICES.md` and `LICENSES/`.
