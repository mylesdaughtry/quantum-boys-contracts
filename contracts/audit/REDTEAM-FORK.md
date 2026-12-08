# Quantum Boys: mainnet-fork red-team of the Seal wallet

**Date:** 2026-12-08 · **Branch:** `claude/seal-redteam-64b805` · **Scope:** independent security test of the
Seal wallet (`src/seal/`), `QuantumBoys.sol` and `RoyaltySplitter.sol`, run against a **mainnet
fork** rather than Foundry's bare 31337 chain. Approach: adversarial, from the code — not assuming
the system is secure. The contracts are **not deployed** anywhere; this is pre-launch testing.

Two parts, as commissioned:
1. Stand up a mainnet-fork harness and run the existing invariant / Monte Carlo suite against the
   forked state.
2. Try to break a Seal: move or steal a Boy, drain ETH, or misdirect the fee, without the proper
   keys and wait.

**Bottom line:** the invariants and the million-action Monte Carlo hold under real mainnet
conditions, and every break attempted below was refused. No new finding. One behaviour worth the
auditor's eye and the known residuals are noted at the end.

---

## Part 1 — fork harness and Monte Carlo

### Harness

No `ETH_RPC_URL` / `MAINNET_RPC_URL` was set in the environment, so the fork uses a public node
(override with `QB_FORK_RPC`). It **is** a real fork: `block.chainid == 1`, the forked block's real
base fee, and real contracts present at their mainnet addresses (WETH is used by the royalty test in
Part 2). `ffi` stayed `false` throughout.

Two things the public node forced, both infra, neither a contract concern:

- **Non-archive node.** The public endpoints serve state only for the last ~128 blocks, so a pinned
  old block's state stops resolving after a few minutes and reads hang. Part 1 was run at a freshly
  pinned block **26,586,600** while it was still current (results below). For Part 2, which re-forks
  per test, the harness runs against a **local `anvil` mainnet fork** (one process pulls upstream
  state once and serves it locally); point `QB_FORK_RPC` at it. `QB_FORK_BLOCK` pins a block (0 =
  latest).
- **One attempt runs non-forked:** freezing a verifier uses the registry's commit → wait 32 blocks →
  prove flow, and that *second* in-test `vm.roll` deadlocks against the local anvil fork (the forked
  attempts advance blocks only once, in `setUp`). Freezing is chain-agnostic, so that one attempt
  (`RedTeamFreeze`) runs on Foundry's local chain, exactly as the existing `BrokenVerifier.t.sol` /
  `Seal.t.sol` freeze tests do.

Test entry points, all under `test/fork/`:

| File | What it does |
| --- | --- |
| `ForkInvariants.t.sol` → `ForkInvariantsTest` | the existing 6 invariants (`Invariants.t.sol`), fuzzed against the forked state |
| `ForkInvariants.t.sol` → `ForkMonteCarloTest` | the random-lives Monte Carlo (`MonteCarlo.t.sol`), forked |
| `RedTeam.t.sol` → `RedTeam` | the Part-2 break attempts, on the fork (9 tests) |
| `RedTeam.t.sol` → `RedTeamFreeze` | the freeze-escape attempt, non-forked (1 test, see above) |

The whole system is deployed fresh onto the fork in `setUp()` (via the existing `Base`/`InvariantsBase`
harness, with mock verifiers), then the random lives play out with the mainnet chain id baked into
every Seal digest. **All 10 break attempts are refused (10/10 tests pass); all 6 fork invariants and
the 1,000,000-action fork Monte Carlo hold.**

### Results

**Invariant suite (fuzzed, forked):** all 6 pass, 0 reverts across ~4,000 handler calls.

```
[PASS] invariant_fork_saleMoneyIsExact
[PASS] invariant_fork_feesAreExact
[PASS] invariant_fork_sealedBoysOnlyMoveByTheirSeal
[PASS] invariant_fork_theBoxHolds
[PASS] invariant_fork_sealsStaySealsAndCountersOnlyGrow
[PASS] invariant_fork_supplyAndWalletLimits
(543 s; every handler selector called 289–335 times, 0 reverts)
```

**Monte Carlo (forked), 1,000,000 actions** (`MC_LIVES=2000 MC_STEPS=500`):

```
FORK chainid 1 · block 26586600 · basefee 1,338,619,903 wei
MC actions 1,000,000
MC Boys minted 52,584 · sealed at the end 21,670
MC orders queued by a main key 62,785 · run after their wait 6,869
MC runs refused: too early 37,661 · alarm/lockdown/key change 8,783 · expired or gone 144,713
MC attempts to move a sealed Boy without its Seal 57,414
MC of those that worked (must be 0)                     0
MC orders that ran when they should not (must be 0)      0
(161 s; all five properties checked after each of the 2,000 lives — all held)
```

### Fork vs non-fork: differences observed

- The Monte Carlo's PRNG is seeded deterministically, so the *action sequence* is identical to the
  documented non-fork run; the fork changes `block.chainid` (1, not 31337), the base fee, and makes
  real contracts reachable. The action counts above match the non-fork figures in
  `audit/montecarlo/RESULTS.md` (e.g. the 57,414 sealed-Boy-theft attempts), confirming the core
  logic behaves identically under mainnet conditions — the chain-id binding in every digest did not
  change any outcome, as expected.
- **Gas/behaviour:** no behavioural difference. The one real-mainnet-dependent path exercised,
  `RoyaltySplitter.splitToken` against live WETH, behaved exactly as against a mock ERC-20 (Part 2,
  royalty test). The forked invariant fuzzing ran markedly slower in wall-clock (~9 min vs the
  non-fork suite) purely from the fork's lazy RPC state-loading, not from any contract difference.
- **Caveat:** the invariant/Monte Carlo harness uses the **mock** verifiers (a "signature" anyone
  who knows the public key can compute), as the existing suite does — so it exercises the Seal /
  box / money / registry logic under mainnet conditions, not the real Falcon/SLH-DSA math. The real
  adapters have their own vector tests (`FalconVerifier.t.sol`, `SlhDsaVerifier.t.sol`,
  `SlhDsaEndToEnd.t.sol`); the vendored crypto cores are out of scope (KNOWN-STATE A8).

---

## Part 2 — attempts to break a Seal

Each attempt is a test in `test/fork/RedTeam.t.sol`, run on the fork. Every one is **refused**; the
tests assert the refusal, so they also guard against a regression that would re-open the hole.
The table lists what was tried and the outcome; detail follows.

| # | Attempt | Mechanism tried | Outcome | Test |
| --- | --- | --- | --- | --- |
| 1 | Run a queued order before its wait | `queue` then `run` one second early | **Refused** `OrderNotReady` | `test_attempt_runOrderEarly_refused` |
| 2 | Act at once with the main key alone | main-key-only ERC-1271 signature (permit/off-chain order) | **Refused** `0xffffffff` (needs both keys) | `test_attempt_erc1271_mainKeyAlone_rejected` |
| 3 | Replay a main-key order after the epoch moved | queue, then alarm (epoch++), then run | **Refused** `NoOrder` (order orphaned) | `test_attempt_replayAcrossEpoch_refused` |
| 4 | Divert the sale price via a hostile buyer | `onERC721Received` re-enters `withdraw`/`claimProceeds` | **Refused** `Reentrant`; seller keeps 90%, treasury untouched | `test_attempt_hostileBuyerReentersBuy_blocked` |
| 5 | Strand/mis-route the price via a seller that refuses ETH | seller `receive()` reverts | **Price set aside** in `proceedsOf`; treasury gets only mint money | `test_attempt_sellerRefusesEth_priceSetAside` |
| 6 | Backup-key thief takes the Seal | alarm + `startRecovery`, owner holds both keys | **Refused**: one both-keys `setBackup` kills the recovery and alarm | `test_attempt_backupThiefTakeover_bothKeysWin` |
| 7 | Trap a holder by freezing their main verifier | canary-freeze Falcon, then try to move a Boy | main key dead, **both keys still escape** (different algorithms) | `test_attempt_freezeMainVerifier_bothKeysStillEscape` (non-forked, see Harness) |
| 8 | Misdirect the EIP-2981 royalty (real WETH) | pay the splitter in live mainnet WETH, then `splitToken` | **Exactly half/half**, nowhere else | `test_attempt_wethRoyaltyMisdirect_splitsHalfAndHalf` |
| 9 | Drain/cross-split the splitter | malicious token whose `transfer` re-enters `splitToken` | **Refused** `Reentrant`; each side gets its half | `test_attempt_maliciousTokenReenters_blocked` |
| 10 | Claim/grind someone's counterfactual Seal address | `createSeal` with their public keys, forged signatures | **Refused** `BadSignature`; address binds to both keys | `test_attempt_claimCounterfactualSeal_needsValidSignatures` |

### Notes on the harder attempts

**The box (1–3).** An order's ready time is `queueTime + orderDelay`, with `orderDelay ∈ [3,30] days`
fixed at creation and changeable only by a signed action that itself waits; there is no path to a
smaller delay, so `run` before `readyAt` is always `OrderNotReady`. A signed action's id binds the
Seal's `epoch`; the alarm and every key change bump the epoch, so `run` recomputes a *different* id
and finds nothing (`NoOrder`) — waiting orders are orphaned, not merely flagged. ERC-1271 is the one
"act at once" path reachable off-chain, and it requires both keys, so the main key alone can never
produce a valid `isValidSignature`, closing the obvious box bypass.

**Money / reentrancy (4–5).** `buy` moves the Boy, pays the fee to the splitter and pays the seller
(or sets the price aside in `proceedsOf`) **before** it calls the buyer's `onERC721Received`, and
`mint`/`buy`/`withdraw`/`claimProceeds` share one transient money lock. A buyer that re-enters to
sweep the price to the treasury is refused with `Reentrant`, and the seller keeps the 90%. A seller
that refuses ETH has its 90% booked in `proceedsOf`/`proceedsOwed`; `withdraw` then moves only the
mint money to the treasury and can never take the set-aside proceeds. Confirmed the arithmetic:
`feeOf = mulDiv(price,10,100)` is exactly 10% rounded down and matches the invariant's accounting.

**Recovery / alarm / freeze (6–7).** With the owner holding both keys, a backup-key thief who sounds
the alarm and starts a recovery is beaten by a single both-keys `setBackup`: it cancels the pending
recovery, ends the lockdown and replaces the backup key, after which the thief can neither finish
the deleted recovery (`NoRecovery`) nor re-arm the alarm with the now-stale backup key
(`BadSignature`). `executeWithBoth` works during a lockdown and — because the two keys are on
different algorithms — ignores the registry, so freezing the main (Falcon) verifier kills the
main-key-only path (`Untrusted` even to `queue`) but never traps a holder who has both keys. (The
one-key-each case where a lone backup key wins after 7 days is the accepted residual A1, by design.)

**The fee splitter (8–9).** `royaltyInfo` names the splitter and 10%; a royalty paid to the splitter
in **real mainnet WETH** is paid out by `splitToken` exactly half to the artist and the rest (half +
odd wei) to the treasury, to the two addresses fixed at deploy and nowhere else. A malicious token
whose `transfer` re-enters `splitToken` is stopped by the splitter's transient lock (`Reentrant`),
so it can neither double-pay nor cross-split; the splitter holds no other value a hostile token
could reach.

**CREATE2 / factory (10).** A Seal's address is `CREATE2(implementation, keccak256(main, backup))`,
and `createSeal` requires a valid possession signature from **each** key. An attacker who knows a
victim's public keys but not the private keys cannot produce those signatures (against the real
verifiers), so they cannot occupy a victim's counterfactual address; and grinding a different
key-pair to the same address is a keccak/address preimage, infeasible. (With the mock verifier,
knowing a public key is enough to sign, so this test demonstrates the *signature gate* rather than
the crypto; the real possession requirement is covered end-to-end in `SlhDsaEndToEnd.t.sol` and the
deploy rehearsal.)

---

## For the external audit

- **One behaviour to eyeball, not a bug:** a Seal's **fixed-price listing is a standing
  authorization** that survives until the Boy moves, the listing expires, the Seal's epoch changes
  (key change / alarm), or its main verifier is frozen. A main-key thief who gets a `list` order
  past the wait can therefore have the Boy sold — but the proceeds go to the *Seal*, not the thief,
  and extracting them needs another signed action that also waits, so there is no theft, only a
  forced cheap sale that the backup-key alarm (which deletes the listing via the epoch bump) stops.
  Worth confirming the auditor agrees this is adequately bounded.

- **Residuals confirmed, not re-reported** (see `KNOWN-STATE.md`): A1 (lone backup key wins after 7
  days), A2/OA-1 (a canary can't catch a break that needs a real key/signature — the holder-chosen
  3–30 day wait plus the backup-key alarm is the defence), A8 (vendored Falcon/SLH-DSA cores
  unaudited), A14 (nothing in-repo watches a Seal), A17–A21.

- **What this red-team did not cover:** the real Falcon/SLH-DSA cryptographic soundness (A8), the
  renderer/art pipeline, the deploy script, and the wallet — all out of this task's scope.

## How to reproduce

Part 1 runs directly against a public node, pinned to a *current* block (within the node's ~128-block
state window):

```bash
cd contracts
QB_FORK_BLOCK=<recent block> forge test --match-contract ForkInvariantsTest -vv   # ~9 min, lazy RPC loads
QB_FORK_BLOCK=<recent block> forge test --match-contract ForkMonteCarloTest -vv   # short default
MC_LIVES=2000 MC_STEPS=500 QB_FORK_BLOCK=<recent block> forge test --match-contract ForkMonteCarloTest -vv
```

Part 2 re-forks per test, so run it against a local `anvil` fork (reliable, no per-test throttling):

```bash
cd contracts
anvil --fork-url https://ethereum-rpc.publicnode.com --fork-block-number <recent block> --port 8546 &
QB_FORK_RPC=http://127.0.0.1:8546 QB_FORK_BLOCK=0 forge test --match-path 'test/fork/RedTeam.t.sol' -vv
```

`QB_FORK_RPC` picks the node (default public), `QB_FORK_BLOCK` the block (0 = latest). With an
**archive** RPC you can pin any historical block for both parts. The `RedTeamFreeze` contract is
non-forked and needs no RPC.
