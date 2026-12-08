# Monte Carlo results (2026-12-06)

Four simulations. Each runs the real code (or, for the reveal, a Python copy checked against the
contract) many times with random inputs. All are seeded, so they give the same numbers again.

| # | What | How to run it (from the QB folder) | Time |
| --- | --- | --- | --- |
| 1 | The whole system, a million random actions | `cd contracts && MC_LIVES=2000 MC_STEPS=500 forge test --match-contract MonteCarloTest -vv` | 2.5 min |
| 2 | The reveal: which Boy gets which picture | `python3 -I contracts/audit/montecarlo/mc_reveal.py 200000` | 3.5 min |
| 3 | The art builder's picking of the 512 Boys | `python3 -I contracts/audit/montecarlo/mc_art.py` | 1.5 min |
| 4 | A thief with one key against the holder | `python3 -I contracts/audit/montecarlo/mc_race.py` | 10 s |

## 1. The whole system: a million random actions

`test/invariants/MonteCarlo.t.sol`. 2,000 random "lives" of 500 actions each against the real
QuantumBoys, Seal, SealFactory and registry (signature checks by the test's stand-in verifiers):
mints, sealing and unsealing, sales, withdrawals, main-key orders queued and run, alarms, time
passing, and attempts to move a sealed Boy without its Seal. After every life the five properties
of the invariant suite are checked.

| | Count |
| --- | --- |
| Actions | 1,000,000 |
| Boys minted | 52,584 |
| Boys sealed at the end of a life | 21,670 |
| Orders queued by a main key | 62,785 |
| Orders run after their 3 days | 6,869 |
| Runs refused: too early | 37,661 |
| Runs refused: alarm, lockdown or key change | 8,783 |
| Runs refused: expired or already gone | 144,713 |
| Attempts to move a sealed Boy without its Seal's action | 57,414 |
| **Of those that worked** | **0** |
| **Orders that ran early, during a lockdown or after an alarm** | **0** |
| Sale money exactly accounted for, supply and wallet limits kept | every life |

Run again on 2026-12-07 after the run-2 fixes: the same counts, all checks held. Since then, one
listing sale in three goes to a buyer contract that tries to send the price to the treasury when the
Boy arrives (audit run 2, QB-5); with the old `buy` the sale-money check fails, with the fix it holds.

The invariant suite itself (`Invariants.t.sol`, 100,000 calls, actions picked evenly) also holds,
but there most orders die before their 3 days are up; this run lets time pass more often so that
orders do run and the box is tested from both sides. The test fails if no order ever ran.

Not covered here: the real Falcon and SLH-DSA verifiers (the other suites cover them), recovery,
freezing a verifier, and the reveal.

## 2. The reveal

`mc_reveal.py`, 200,000 random block hashes. Its seed and shift are checked against the contract
code by `test_montecarlo_offsetVectors` in `test/Renderer.t.sol`.

- **Every shift is equally likely.** Each of the 512 shifts came up between 335 and 452 times
  (390.6 expected). Chi-square 519.2; a fair draw gives about 511, and under 588 in 99% of runs.
- **Which ids you hold doesn't matter.** Chance of getting the single rarest picture:

  | Wallet | Got it | Fair share |
  | --- | --- | --- |
  | ids 1-10 | 1.97% | 1.95% |
  | ids 503-512 | 2.02% | 1.95% |
  | ten ids spread out | 1.94% | 1.95% |
  | one id | 0.18% | 0.20% |
  | 50 ids in a row | 9.91% | 9.77% |

- **Choosing among candidate reveal blocks helps whoever can do it.** A holder of ten Boys who
  could pick the best of k reveal blocks gets the rarest picture 1.97% (k = 1), 9.5% (k = 5),
  18% (k = 10), 63% (k = 50) of the time. On Ethereum that is the proposer of the reveal block
  (who can try many versions of their own block), or everyone agreeing to let a reveal lapse for
  256 blocks. Known and accepted (KNOWN-STATE A7); the number shows what it is worth.

## 3. The art builder's picking

`mc_art.py`, calling `make_combos` in `art/build_art.py` directly.

- **2,000 random collections** (3 to 9 layers, 2 to 12 pieces each, mixed weights, 0 to 8 rules):
  1,715 built; 265 refused because the layers make fewer than 512 combinations; 20 refused with the
  "only N different Boys could be made" message. Every built set had 512 different Boys, kept every
  rule, and came out the same when built again from the same seed.
- **Weights are a tendency, not exact counts.** Over those collections a piece's share landed a
  median 0.9 percentage points from what its weight asked for, 4.8 points at the 95th percentile,
  and far off (up to 83 points) when the layers barely make 512 combinations, because then the
  need for 512 different Boys overrides the weights.
- **With the stand-in layers, 2,000 different seeds:** counts are close on average, but any one
  build varies. A piece asked for at 41 Boys came out between 35 and 60 (95% of builds). Rare
  pieces come out a little more common than asked (Crown: asked 41, mean 46.6), and pieces named in
  a "never together" rule come out less common (Halo: asked 61, mean 51.8; Visor: asked 128, mean
  114.6). `rarity.txt` shows the real counts of the build.
- **Rare Boys don't bunch up in the list.** Position in the list barely predicts rarity
  (correlation 0.04); a wallet's ten consecutive ids get four or more of the 50 rarest Boys 1.09%
  of the time, against 1.14% if the list were shuffled.

## 4. A thief with one key against the holder

`mc_race.py`, 200,000 trials per cell. The rules are the contract's (3 days for a main-key order,
7 days for a recovery; holders now pick 3 to 30 days, run in section 4b). **How holders behave is assumed, not measured**: how often they look, and
that once they notice they act in a median 6 hours (5% take over 43 hours). The assumptions are at
the top of the file.

Chance the thief wins:

| The holder looks | Main key stolen, nothing watching | with a watchtower (up 90%) | Backup key stolen, nothing watching | with an alert service (up 90%) |
| --- | --- | --- | --- | --- |
| every day | 2.9% | under 0.01% | 0.35% | 0.26% |
| every 3 days | 15.7% | under 0.01% | 0.57% | 0.28% |
| every week, like clockwork | 63.8% | 0.03% | 7.1% | 0.29% |
| about weekly, irregular | 70.2% | 0.03% | 40.0% | 0.28% |
| about every 2 weeks | 83.6% | 0.04% | 62.9% | 0.29% |
| about monthly | 92.0% | 0.04% | 80.7% | 0.29% |

- Against a **main-key** thief a watchtower holding the holder's pre-signed alarm stops the order
  itself.
- Against a **backup-key** thief it cannot: the thief locks the Seal down first, and the
  pre-signed cancel is refused during a lockdown (`Seal.cancelRecoveryWithSignature`). It can only
  tell the holder, who must then move the Boy out with both keys. The 0.3% left is holders who
  take more than a week to act after being told.

**What it means:** the box protects holders who look often or have something watching. The wallet
makes the pre-signed alarm file, but nothing in this repository watches a Seal or alerts a holder.

### 4b. The holder picks the wait (2026-12-07)

The owner decided each holder picks their Seal's wait for main-key orders, 3 to 30 days, with 7
suggested (outside audit 1, OA-1). `mc_race.py` now runs the main-key table for 3, 7 and 30 days
(same assumptions, same seed). Chance a main-key thief's order goes through, nothing watching:

| The holder looks | 3-day wait | 7-day wait | 30-day wait |
| --- | --- | --- | --- |
| every day | 2.87% | 0.35% | under 0.01% |
| every 3 days | 15.65% | 0.57% | under 0.01% |
| every week, like clockwork | 63.78% | 7.10% | under 0.01% |
| about weekly, irregular | 70.18% | 40.00% | 1.48% |
| about every 2 weeks, irregular | 83.59% | 62.84% | 12.16% |
| about monthly, irregular | 91.96% | 80.68% | 37.38% |

With a watchtower up 90% of the time that sounds the holder's pre-signed alarm itself: at most
0.04% with a 3-day wait, and 0 in 200,000 for every row with 7 or 30 days. A watcher that runs only
while the holder's browser is open is a watchtower with lower uptime, so its real figure sits between
the two columns. The backup-key table is unchanged (the recovery wait is still 7 days).
