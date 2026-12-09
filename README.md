# Quantum Boys: contracts

Quantum Boys is a collection of 512 NFTs on Ethereum, free to mint (gas only). A Boy can sit in a "Seal", a smart wallet
that acts only on post-quantum signatures checked on Ethereum: a Falcon-512 main key and an
SLH-DSA-SHA2-128s backup key. Main-key actions wait for a time each holder picks (3 to 30 days);
the backup key can sound an alarm; both keys together act at once while both keys' verifiers are trusted. Nobody has power over anyone's Seal: no owner, no pause, no upgrade.
The mint runs in three phases from its start: the first hour only wallets on an allowlist mint,
1 each; the second hour, still allowlist only, up to 2 each in all; then the public sale, open to
everyone, up to 6 per wallet over the whole sale.
Sales in the collection's built-in market pay a 10% fee, half to the treasury and half to the
artist; other marketplaces are asked for the same through EIP-2981.

**Not deployed anywhere yet.** Published for review before launch.

This is the Solidity part of the version frozen for audit on 2026-12-09 (tag
`audit-freeze-2026-12-09`): the second freeze of 2026-12-08 (tag `audit-freeze-2026-12-08b`) plus
the free mint and its allowlist (`allowlistMint`, `capFor`, `publicStart`, and
`script/allowlist.mjs`, which builds the Merkle root and each wallet's proof). See
`contracts/audit/SCOPE.md`, item 9, and `contracts/audit/KNOWN-STATE.md` D7. Earlier freezes:
`audit-freeze-2026-12-08b` (a second outside audit and our own third multi-agent audit),
`audit-freeze-2026-12-07c` (the collection's fee), `-07b` (outside audit 1 and the
holder-chosen wait), `-07` (the first). Every file here is byte for byte that version:
`FILES.sha256` lists them (`shasum -a 256 -c FILES.sha256`). The holder wallet
and the art builder are not in this repository, and the art here is a stand-in, not the
collection's art.

- What to review, and what is already known: `contracts/audit/SCOPE.md`, `contracts/audit/KNOWN-STATE.md`
- The design in full: `contracts/README.md`

## Build and test

Foundry (built and tested with forge 1.8.4, solc 0.8.36, `via_ir`):

```bash
cd contracts && forge build --force && forge test
```

`contracts/script/rehearse-local.sh` needs the wallet's key tool, so it does not run from this
repository. `contracts/script/allowlist.mjs` is included so you can read it; running it needs a
hashing package from the wallet, which is not in this repository. No test depends on it.

## Vendored code

- `vendor/ETHFALCON`: ZKNox ETHFALCON (Falcon-512), commit `5d60fa1`, under its own licence.
- `vendor/slhdsa-solidity`: SKALE slhdsa-solidity (SLH-DSA), commit `30b9d8b`, under its own licence.
- `contracts/lib`: OpenZeppelin Contracts 5.1.0 and forge-std 1.16.2.

Neither post-quantum library has been audited, by its authors' account.
