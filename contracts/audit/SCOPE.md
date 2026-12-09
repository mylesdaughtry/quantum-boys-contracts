# Quantum Boys: audit scope

For the audit firm. One page on what to audit, how to run it, and what is already known.

**Status:** not deployed anywhere. **Version to audit:** the freeze of 2026-12-09, git tag `audit-freeze-2026-12-09`: the 1,045 files
listed in `FREEZE-2026-12-09.sha256` (SHA-256 of its list: `6d48ac25ce73ad9e9a43448002bd24b18fdabadcaf9af68566982a4c4a260daa`).
To check your copy, from the project folder: `tail -n +5 contracts/audit/FREEZE-2026-12-09.sha256 | shasum -a 256 -c`.
It makes the mint free, with an allowlist for the first two hours and 6 per wallet (item 9 below),
on top of the second freeze of 2026-12-08 (tag `audit-freeze-2026-12-08b`, list
`FREEZE-2026-12-08b.sha256`), which added the fixes for our own audit run 3 (`FUSED-AUDIT-2026-12-08-run3.md`) to the first freeze of
2026-12-08 (list `FREEZE-2026-12-08.sha256`, the version run 3 audited; it was never committed on
its own, so it has no tag), which added the fixes for outside audit 2 (`OUTSIDE-AUDIT-2-2026-12-08.md`) to the third freeze of
2026-12-07 (tag `audit-freeze-2026-12-07c`, list `FREEZE-2026-12-07c.sha256`), which added the
collection's fee (item 7 below) and the test setting in `foundry.toml` to the second freeze (tag
`audit-freeze-2026-12-07b`, list `FREEZE-2026-12-07b.sha256`), which added the fixes for outside
audit 1 and the holder's wait to the first (tag `audit-freeze-2026-12-07`, list
`FREEZE-2026-12-07.sha256`). The earlier lists are kept for reference.
Build outputs, `node_modules`, this file and the out-of-scope `canary/` are not in the list. The two
vendored libraries' own git histories are kept beside them as `.git-upstream`, outside the repository.

## What it is

512 NFTs ("Boys") on Ethereum mainnet, free to mint (an allowlist for the first two hours, then a public sale, 6 per wallet). A Boy can sit in a "Seal", a smart wallet that
acts only on post-quantum signatures: a Falcon-512 main key and an SLH-DSA-SHA2-128s backup key.
Main-key actions wait in "the box" for the wait each holder picks (3 to 30 days); the backup key can sound an alarm; both keys together
act at once; a lost main key is recovered by the backup key after 7 days. Nobody has any power
over anyone's Seal: no owner, no council, no pause, no upgrade. The art is fully on chain and fixed
at launch. The design in full: `../README.md`.

## In scope

| Part | Files | Size |
| --- | --- | --- |
| Contracts | `contracts/src/` (QuantumBoys, RoyaltySplitter, QuantumBoysRenderer, seal/Seal, seal/SealFactory, seal/VerifierRegistry, seal/PQVerify, verifiers/FalconVerifier, verifiers/SlhDsaVerifier, interfaces) | about 1,800 lines |
| Launch | `contracts/script/DeployQuantumBoys.s.sol`, `script/ArtData.sol`, `script/rehearse-local.sh` | about 860 lines |
| Verifier libraries (vendored, unaudited by their authors' account) | `vendor/ETHFALCON/src` (ZKNox, commit `5d60fa1`): what `FalconVerifier` imports, `ZKNOX_falcon_core.sol`, `ZKNOX_HashToPoint.sol` and the NTT files. `vendor/slhdsa-solidity/src` (SKALE, commit `30b9d8b`): `SLHDSA.sol`, the SHA2-128s path | about 3,000 lines in all, a part of it used |
| Art builder | `art/build_art.py` (Python, standard library only): cleans the owner's SVG/PNG layers and packs the art file the contracts store | about 900 lines |
| Holder wallet | `wallet/` (a static web page, no build step, and `cli.js`, the offline key tool the treasury signs the launch with); its four pinned packages in `wallet/vendor` (`@noble/post-quantum` 0.7.1, `@noble/hashes`, `@noble/curves`, `@noble/ciphers` 2.4.0; hashes in `wallet/vendor/LOCK.json`) | about 2,600 lines of ours |

Out of scope: `canary/` (an earlier idea, not part of the launch), `contracts/audit/v1-draft/` and
`contracts/audit/pocs/` (the first draft and the attacks on it, kept for history),
OpenZeppelin 5.1.0 and forge-std 1.16.2 in `contracts/lib/` as libraries (how we override
OpenZeppelin's ERC-721 IS in scope).

## What we most want looked at

1. **Can a sealed Boy move without its Seal's signed action?** `QuantumBoys._isAuthorized`, the
   transient approvals, every OpenZeppelin ERC-721 path.
2. **The Seal:** replay across chains, Seals, purposes, nonces and key epochs; the box (queue, run,
   tear up, alarm, lockdown); recovery; `executeWithBoth`; ERC-1271; the relayer fee and gas floor.
   New since run 2: the alarm sounds only once until lifted, and an action can't start another
   action of the same Seal. New since outside audit 1 (2026-12-07): each holder picks their Seal's
   wait (3 to 30 days; both keys sign it at creation; `setOrderDelay` changes it), the gas floor is
   checked before each call, and a new backup key ends the alarm.
3. **The two verifiers and the libraries under them.** Exact lengths, one encoding per key and
   signature, clean false on bad input, and the cryptography itself. Both libraries are marked
   unaudited by their authors. This is where an outside expert adds the most.
4. **VerifierRegistry (no council):** the canary keys, the commit-reveal freeze, the bounties, the
   30-day listing wait, what a freeze does to Seals. A canary only catches a forgery made from
   nothing (outside audit 1, OA-1); the owner kept it that way (KNOWN-STATE A2).
5. **The launch script:** can any of its checks pass when it shouldn't; what a half-finished launch
   leaves behind; what the treasury's two signatures do and don't cover, and whether `cli.js`'s
   `check-launch` (it rebuilds the message from the chain, deployer, nonce and both keys) can be
   fooled.
6. **The art path:** the builder's allow-lists (it was a deny-list until 2026-12-06 and was broken;
   see below), the renderer's reads across data contracts, and what marketplaces are asked to show
   (the picture, and an HTML hover page with a Content-Security-Policy).
7. **The collection's fee (new 2026-12-07, after outside audit 1):** 10% of every sale in the
   built-in market to `RoyaltySplitter`, which anyone can trigger to pay half to the artist's Seal
   and the rest to the treasury (`split`, `splitToken`); `royaltyInfo` (EIP-2981) asks other
   marketplaces for the same. Can the fee be skipped in the built-in market, stall a sale or a
   payout, or reach anyone else? The artist's Seal may not exist at launch (its address follows
   from the artist's keys); the launch script checks it. KNOWN-STATE D14, A22 to A24.
8. **The wallet:** the digests it signs against the contracts' own, the key file and paper backup
   code, the Falcon conversions, the page's Content-Security-Policy, and the `@noble` packages
   (`@noble/post-quantum` is not independently audited and its Falcon signing makes no
   side-channel claim).
9. **The free mint and its allowlist (new 2026-12-09, after outside audit 2):** `allowlistMint`
   (an OpenZeppelin Merkle proof of `keccak256(bytes.concat(keccak256(abi.encode(wallet))))` against a
   root fixed at deploy), `mint` (public sale only), `capFor`, `publicStart`. The limits: 1 per
   wallet in the first hour, 2 in all by the end of the second, 6 over the whole sale. Can a wallet
   mint before its phase, past its limit, without being on the list, or with someone else's proof?
   Is counting by `tx.origin` (or a Seal acting for itself) right here? The root comes from
   `script/allowlist.mjs`; the launch script requires one on mainnet. KNOWN-STATE D7.

The longer list, by file: `../README.md`, "Audit focus".

## How to build and run

Needs Foundry (built and tested with forge 1.8.4, solc 0.8.36, `via_ir`), Node 24, Python 3.12 or
later, OpenSSL 3.5 or later (for the SLH-DSA key in the rehearsal). Nothing is downloaded at build
time (`offline = true`); `ffi` is off.

```bash
cd contracts && forge build --force && forge test
```
```bash
cd contracts && bash script/rehearse-local.sh
```
```bash
python3 -I art/test_build_art.py
```
```bash
cd wallet && node --test test/core.test.js test/e2e.test.js
```

- On 2026-12-07, after the fixes for outside audit 1 and the collection's fee, all pass: 239
  contract tests, 32 art builder tests, 27 wallet unit tests and 20 wallet tests on a live local
  chain with the real verifiers; the rehearsal; and the Monte Carlo
  (a million random actions, `montecarlo/RESULTS.md`; run before the fee, which its invariants
  now also check).
- On 2026-12-09, with the free mint and its allowlist: 280 contract tests (14 in
  `test/MintPhases.t.sol`, one of them a fuzz test), 29 wallet unit tests, 20 live-chain wallet
  tests and the rehearsal pass.
- `foundry.toml` turns off Foundry 1.8's `dynamic_test_linking`. With it on, a test that expects
  a contract creation to revert stops there and passes, and its later lines never run.
- `rehearse-local.sh` runs the whole launch on a throwaway local chain with the real verifiers:
  plan, the treasury signs offline with both keys, run, re-check, a trial sale.
- Always `forge build --force` before trusting a result that compares deployed code with the
  build: a partial rebuild can make that comparison refuse a correct launch (it fails safe).
- Never run two forge processes on the project at once; the build cache does not survive it.

## What is already known

| Read this | For |
| --- | --- |
| `KNOWN-STATE.md` | The design decisions (a deviation from one IS a finding) and the accepted residuals, each with what would reopen it. Start here. |
| `FINDINGS.md` | Our own adversarial review of the first draft (86 agents, 90 findings, each with a proof test), what v2 changed, a second review, and everything since. |
| `FUSED-AUDIT-2026-12-06.md` and `-run2.md` | The latest internal pass. Run 1 broke the art cleaner (QB-1 to QB-4, fixed). Run 2 (24 specialists, 2026-12-07) found 17 new problems (QB-5 to QB-21), among them a high one in `buy` (a buyer's contract could send the seller's money to the treasury). All but one are fixed, each with a test that fails against the old code; the owner kept QB-16 as a known limit (see the list below). Status table: `FINDINGS.md`, "Fused audit run 2". |
| `OUTSIDE-AUDIT-1-2026-12-07.md` | An outside AI audit of the 2026-12-07 freeze, focused on the post-quantum path: 1 medium, 2 low, no forgery flaw found in the verifiers. Our answers: `FINDINGS.md`, "Outside audit 1". |
| `FUSED-AUDIT-2026-12-08-run3.md` | Our third internal pass (2026-12-08): web research on Falcon, SLH-DSA and the quantum threat, 31 specialists including post-quantum verifier cores and a quantum-capable attacker, 3 checks per finding. No critical or high; 6 medium and 4 low (QB-22 to QB-31). Nine fixed, among them a change of rule the owner chose: both keys can't act at once while one verifier is frozen (QB-24, D17). QB-31, in the vault page, is open. Status table: `FINDINGS.md`, "Audit run 3". |
| `OUTSIDE-AUDIT-2-2026-12-08.md` | The second outside AI audit, briefed to break into a Seal: 1 medium, 3 low, nothing that moves a Boy or ETH early or forges a signature. Three fixed (both-keys actions count on their own, the alarm cancels an older recovery, the two keys stay different keys), one left as written (A25). Our answers: `FINDINGS.md`, "Outside audit 2". |
| `montecarlo/RESULTS.md` | Four simulations: a million random actions against the contracts, the reveal, the art picker, and a thief with one key against the holder. |

Open and known, not for you to find again:
- The art in `art/build` is a stand-in until the owner's layer files arrive; the launch script
  refuses it on mainnet.
- Nothing watches a Seal or alerts a holder yet (KNOWN-STATE A14); the extension is to. The box's
  wait (3 to 30 days, the holder's choice) only helps a holder who looks, or has a watchtower
  (`montecarlo/RESULTS.md` 4b).
- A verifier flaw that starts from a real key or signature can't be shown on a canary key, so it
  freezes nothing (outside audit 1, OA-1; KNOWN-STATE A2). Kept: there are no witness keys.
- The hover page has been tried in one desktop browser only, not on phones or on OpenSea.
- The treasury's keys, the mint dates and a test-network rehearsal with the real keys are still to
  come.
- Whoever builds the reveal block can choose which Boy gets the rarest art (run 2, QB-16; KNOWN-STATE
  A21). The owner kept the block-hash reveal as a known limit, written in the README. The reveal
  block is now 70 blocks after scheduling, past the proposers Ethereum names in advance.
- The fee is certain only in the built-in market; other marketplaces pay it only if they choose
  to, and private sales pay nothing (KNOWN-STATE A22). The treasury buys Boys with its half by
  hand; nothing in the contracts does that (A24).
- Money: `buy` pays the fee and the seller before it calls the buyer, and `mint`, `buy`, `withdraw`,
  `claimProceeds` share one transient lock (since run 2). Listings made before the reveal end when
  it is scheduled. A canary proof waits 32 blocks between commit and reveal.

## What we'd like back

Findings with a proof where possible (a Foundry test in `contracts/test/`, a layer file for the
art builder, or steps in the wallet), severity by what a holder or the treasury can lose, and for
each fix you suggest, what it would break. Questions: CONTACT_LINE
