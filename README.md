# Quantum Boys: contracts

Quantum Boys is a collection of 512 NFTs on Ethereum. A Boy can sit in a "Seal", a smart wallet
that acts only on post-quantum signatures checked on Ethereum: a Falcon-512 main key and an
SLH-DSA-SHA2-128s backup key. Main-key actions wait for a time each holder picks (3 to 30 days);
the backup key can sound an alarm; both keys together act at once while both keys' verifiers are trusted. Nobody has power over anyone's Seal: no owner, no pause, no upgrade.
Sales in the collection's built-in market pay a 10% fee, half to the treasury and half to the
artist; other marketplaces are asked for the same through EIP-2981.

**Not deployed anywhere yet.** Published for review before launch.

This is the Solidity part of the version frozen for audit on 2026-12-08, second freeze (tag
`audit-freeze-2026-12-08b`): the third freeze of 2026-12-07 (tag `audit-freeze-2026-12-07c`) plus
the fixes for a second outside audit and for our own third multi-agent audit. Among them, both
keys together are refused while one of a Seal's two verifiers is proved broken, and a listing
says whether it was priced before the reveal (see `contracts/audit/SCOPE.md` and
`contracts/audit/KNOWN-STATE.md`). Earlier freezes: `audit-freeze-2026-12-07c` (the
collection's fee), `-07b` (outside audit 1 and the holder-chosen wait), `-07` (the first). Every file here is byte for byte that version:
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
repository.

## Vendored code

- `vendor/ETHFALCON`: ZKNox ETHFALCON (Falcon-512), commit `5d60fa1`, under its own licence.
- `vendor/slhdsa-solidity`: SKALE slhdsa-solidity (SLH-DSA), commit `30b9d8b`, under its own licence.
- `contracts/lib`: OpenZeppelin Contracts 5.1.0 and forge-std 1.16.2.

Neither post-quantum library has been audited, by its authors' account.
