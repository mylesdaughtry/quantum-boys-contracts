# Quantum Boys: pre-audit security assessment

**Date:** 2026-12-04 · **Code reviewed:** the v1 draft (now kept in `audit/v1-draft/`) and `canary/` · **Status:** fixes applied in v2 (`src/`). See "Status after the v2 fixes" below.

This is an internal adversarial review, written to hand to the audit firm. It does not replace their audit.

## How it was done

- **Attack:** 21 attacker agents, each given one angle on how to break the system. The first 15 angles were chosen up front. A critic then looked for gaps and added 6 more.
- **Prove:** each distinct finding went to a separate skeptic agent. Its job was to prove the finding with a Foundry test that passes only while the problem exists, or to refute it. Proven findings also got a minimal fix, tested in a scratch copy against the full suite.
- **Cross-check:** three specialist reviewers from the agentic-council plugin reviewed every verdict: Cipher (cryptography and post-quantum), Skeptic and Prover (formal invariants).
- **Re-run:** every saved proof was re-run by hand against the current `src/`, and every one reproduces:
  - attack proofs: 158 checks in 48 files
  - mutation-killer tests: 50 checks (6 of them for the canary)
  - the original 61 tests still pass
- **Scale:** 86 agents, about 4.8M tokens, roughly 2 hours.

**Results:** round 1's 109 raw findings merged to 53 distinct issues, and round 2 added 37 new ones, for 90 in total.

- 59 of those were proof-checked:
  - 43 proven
  - 6 real but by design
  - 10 refuted or not an issue
- 31 were not proof-checked: 15 info-level and 16 over the proof cap. They are listed at the end with a quick triage.
- The council added 12 more findings, several of them proven with their own tests.
- 472 attack ideas were checked and held up.

All signature checks in these tests use the stand-in verifier. **The real ZKNox Falcon adapter has not been written or tested**, and several findings are about what that adapter must guarantee.

## Status after the v2 fixes

v2 was built with four decisions: Boys stay sealed when sold; each holder opts in to new verifiers and the council can only list and freeze; ZKNox main Falcon at launch; hidden traits and 10 per wallet. The proofs in `audit/pocs/` target the v1 draft in `audit/v1-draft/`, and the v2 tests replay those attacks against the new code. On 2026-12-05 the owner removed the council (see "No council" below). v2 has 168 tests (including all 100 NIST Falcon vectors, NIST's SLH-DSA-SHA2-128s vectors, real OpenSSL SLH-DSA keys end to end, the box, the canary registry, the deploy script, and a 5-property invariant suite), all passing. On 2026-12-06 the owner dropped the canary ladder from the launch (see "No canary ladder" below); its own project (`canary/`, 34 tests) is no longer deployed. Later that day the placeholder renderer was replaced by layered art stored on chain (see "Layered art" below), bringing the suite to 193 tests.

| # | Finding | v2 status | Where it's tested |
| --- | --- | --- | --- |
| 1 | Approvals move sealed Boys without Falcon | **Fixed.** A Seal's approvals are transient and honoured only while that Seal is executing; approvals given before sealing don't carry in. | `QuantumBoys.t.sol` (`test_sealApproval_*`, `test_approvalsGivenBeforeSealing_dontCarryIn`); invariant `sealedBoysOnlyMoveByTheirSeal`, which fails if the old rule is put back |
| 2 | Governance single point of failure | **Fixed by design, then governance removed.** No global swap: each Seal pins its own verifiers and opts in with its own signature. There is no council: anyone lists (30 days, moves nobody; new Seals start on launch verifiers only) and a verifier is frozen only by a canary proof. Codehash pinned; 7702 refused. | `Regressions.t.sol` (`test_anyoneCanListABackdoor_itMovesNobody`, `test_noDeployerPowers`); `Registry.t.sol` |
| 3 | Registry deploy over the gas cap | **Fixed.** No on-chain known-answer test; every step checks at most two signatures. | `test_everyStepFitsUnderTheGasCap_withRealFalcon` |
| 4 | No plan for a Falcon break | **Fixed.** A Falcon break lets anyone forge on a Falcon canary key, so anyone can freeze each Falcon verifier; the SLH-DSA backup recovers onto any trusted verifier; `executeWithBoth` ignores the registry. | `Seal.t.sol` (`test_frozenMainVerifier_mainKeyStops`, `test_executeWithBoth_*`); `Registry.t.sol` |
| 5 | Verifier requirements | **Done** for Falcon: exact lengths, one encoding per key and signature (coefficients < q), clean false on malformed input, no storage/environment/call/gas opcodes, all 100 NIST vectors. **Done** for SLH-DSA-SHA2-128s (`SlhDsaVerifier`, on SKALE's `slhdsa-solidity`): exact lengths (32 / 7,856 bytes), every signature byte hashed, clean false on malformed input (fuzzed), no storage/environment opcodes, and a recorded trace shows its only calls are STATICCALLs to the SHA-256 precompile; NIST's ACVP vectors (pure, internal, pre-hash refused) and fresh OpenSSL signatures with tampering; real backup keys end to end. **Open:** EIP-8052 byte format (a precompile adapter can re-encode; holders opt in with proof of possession), third-party audit of ZKNox's Falcon core and of SKALE's SLH-DSA library (both unaudited). | `FalconVerifier.t.sol`, `SlhDsaVerifier.t.sol`, `SlhDsaEndToEnd.t.sol` |
| 6 | Recovery hygiene | **Fixed.** Key epoch in every digest; watchtower cancel that doesn't use the nonce; backup proven at creation and `setBackup`; recovery can replace the backup; domain prefix on every signed message; signed gas floor and optional named relayer. | `Seal.t.sol` |
| 7 | Sale, money, fairness | **Fixed:** hidden traits until a later-block reveal; 10 per transaction sender; canary paid at each sale; zero canary shares refused; constructor checks (treasury must be a Seal). **Fixed (2026-12-06):** the deploy script re-makes the canary points from the phrase and checks them against the deployed canary and `rung_keys.json`. **Documented:** canary reorg tie, rung-4 address. **No longer applies (2026-12-06):** the canary ladder was dropped, so every canary item here is moot for the launch; all sale money goes to the treasury. | `QuantumBoys.t.sol`, `Regressions.t.sol`, `Deploy.t.sol` |
| 8 | Seals made before they exist | `sealAddress` now refuses keys `createSeal` would refuse. **Still open (documented):** no `Sealed` event for counterfactual Seals, and Boys sent to an uncreated Seal are stuck if its keys are lost. Wallets must create the Seal first. | `test_create_refusesBadKeys_andSealAddressAgrees` |
| 9 | Docs and claims | **Fixed** in the README and the renderer's description. | |
| 10 | Art and legal | **Open:** the owner's final layer files. The art pipeline is built (see "Layered art" below): the art is stored on chain and can't be changed; the deploy script refuses the stand-in art on mainnet and checks the renderer holds exactly the art file, byte for byte. Whether the renderer's output is safe for marketplaces to show (the SVG cleaning in `art/build_art.py`, the renderer's own checks) is for the audit. | `Deploy.t.sol`, `Renderer.t.sol`, `ArtBuild.t.sol`, `art/test_build_art.py` |
| 11 | Test gaps | **Fixed:** canary mutation killers moved into `canary/test/`; the v1 mutations are covered by v2 tests (recovery new-key binding, fail-closed checks, nonce order, deadline, factory salt, chain and Seal binding); an invariant suite runs with `forge test`. | all of `test/` |

New in v2, found while building it: a Seal's fixed-price listing now dies when the Seal changes a key and can't be bought while its verifier is frozen, so listings a forger made before a freeze can't be filled later (`test_listing_sealListingsFollowTheSealsKeys`).

### Independent review of v2 (2026-12-04)

A second adversarial review (Skeptic) of v2 found no critical or high issues: 1 medium, 2 low, 1 info.
Each came with a proof test that passed against v2 as reviewed; those proofs are kept in
`audit/v2-review/`. All four are fixed. `test/ReviewV2.t.sol` replays each attack (now refused) and
the legitimate path it must not break, and each attack test fails when the old code is put back.

| # | Severity | Finding | Fix |
| --- | --- | --- | --- |
| R1 | medium | `executeWithBoth` ignored the registry even when both keys used one algorithm (possible from the factory, and the only escape after a Falcon break moves the main key to SLH-DSA), so a frozen verifier still authorized two forged signatures | When both keys use the same algorithm, at least one of the two verifiers must be trusted. Keys on different algorithms keep the registry-free escape. |
| R2 | low | A freeze before `createSeal` locked Boys already sent to the Seal's address for good, because creation needed verifiers trusted right now | Creation needs verifiers the council has ever activated (listed and past the wait); the backup's must be SLH-DSA. A Seal created on a frozen verifier can't act on its main key alone; its holder leaves with recovery or both keys. |
| R3 | low | A transient approval from one signed action worked again in a later action of the same Seal in the same transaction (a relayer can bundle two) | Approvals are stored with the Seal's nonce and honoured only while it is unchanged; the nonce goes up before each action's calls. |
| R4 | info | Seal mints sent through one relayer shared the relayer's 10-Boy cap (the cap was keyed on `tx.origin`) | A Seal minting as one of its own signed actions counts against its own cap. |

The review also confirmed what held up: outsider transfers and approvals, listing bypasses,
reentrancy in `buy`/`claimProceeds`/`fundCanary`/`mint`, replay across purposes, chains, Seals and
epochs, the council's limits, the inert implementation, money accounting, the reveal, PQVerify's
fail-closed handling (including a 600 KB return bomb), and a Falcon fuzz. Minor, not changed:
`isValidSignature` reverts on a malformed signature instead of returning `0xffffffff`.

### Hardening after the review (2026-12-05)

Working out what a bug in the SLH-DSA verifier would allow found a chain the review didn't: with
the SLH-DSA verifier broken, a forger could fake both SLH-DSA council votes (enough for the freeze
threshold of 2) to freeze Falcon, which stops holders cancelling with their main key; start a
takeover of every Seal with forged backup signatures; and collect after 7 days, because freezing
the broken verifier didn't stop requests already pending. Two gates close it, both tested in
`test/BrokenVerifier.t.sol` (the tests fail with the old code put back):

| Gate | What it does | Cost |
| --- | --- | --- |
| G1 | `finishRecovery` needs the backup key's verifier, which approved the request, to still be trusted. A freeze or deprecation during the 7 days kills every request it approved, with no action from holders. | An honest request pending at that moment dies too, and a holder who lost the main key must wait for a new SLH-DSA verifier. |
| G2 | *Removed with the council (2026-12-05).* Every council action needed a vote from each key type. Now there are no votes to fake: freezing a verifier needs a signature that verifier accepts on a canary key, so a broken SLH-DSA verifier can't freeze Falcon, nor the reverse (`test_brokenSlh_cantFreezeRealFalcon`, `test_brokenFalcon_cantFreezeRealSlh`). | None now. |

### The box (2026-12-05)

Requested by the owner: a stolen or forged main key should not be able to move anything at once;
the owner should get a window to take it back. Built in `Seal.sol`, tested in `test/Box.t.sol`
(17 tests) and in the invariant suite (`invariant_theBoxHolds`: no order ever ran early, during a
lockdown, or after an alarm). Each of 16 protections was removed in turn; 15 are caught by a
test. The 16th, `run` refusing during a lockdown, can't be reached: the alarm changes every
waiting order's id (the epoch) and nothing can be queued while locked. It stays as a second lock.

| Piece | What it does | Cost |
| --- | --- | --- |
| B1 Orders wait | A main-key action is queued and can run 3 days later (`queue`, `run`); since outside audit 1 each holder picks the wait, 3 to 30 days. Both keys act at once (`executeWithBoth`). | Every main-key action, including listing and accepting an offer, takes 3 days. Holders who want speed sign with both keys. |
| B2 Tear up | The main key cancels a waiting order (`cancelOrder`). | None. |
| B3 Alarm | The backup key's `lockdown` kills every waiting order, listing and outstanding signature (the epoch goes up) and shuts the main key out, including from cancelling a recovery, until a recovery replaces it or both keys call `endLockdown`. It only counts while the backup verifier is trusted. | **Trade-off (chosen by the owner, 2026-12-05, over a stalemate where neither key wins):** with one key each, the backup key now wins. A thief with the backup key, against an owner holding only the main key, takes the Seal after 7 days (before, the main key could cancel). An owner with both keys still stops it at once. While SLH-DSA's verifier is trusted but broken, a forger can keep sounding alarms (griefing, not theft) until it is frozen; both keys still work throughout. |
| B4 Jail | A run needs the main verifier to be trusted at run time, so a freeze (a canary proof) during the wait jails every waiting order. | None. |
| B5 No way around | ERC-1271 needs both keys. Approvals are tagged with a run counter (the nonce is now spent at queue time). The relayer fee is paid at run time, to whoever queued, with 50k gas, and a refusal is not fatal (so grabbing a signed order and queuing it from a contract that refuses ETH can't block it). | Integrations that check a Seal's ERC-1271 signature need both of the holder's signatures. |

### No council: canary proofs (2026-12-05)

The owner removed the council: a group of trusted people goes against the project's web3 ethos.
Its one real job, saying "this verifier is broken", is now done by math. Built in
`VerifierRegistry.sol`, tested in `test/Registry.t.sol`, `test/BrokenVerifier.t.sol` and the
real-verifier tests. Each of 16 registry and factory protections was removed in turn and caught
by a test (see the mutation note in the box section for the method).

| Piece | What it does | Cost |
| --- | --- | --- |
| C1 Canary keys | `canaryKey(alg, index)`: public keys from keccak of a fixed phrase, any index. Falcon: 512 coefficients uniform mod q (rejection sampling), in the compact NTT form; signing for one is SIS. SLH-DSA: 32 hash bytes; signing needs a SHA-256 preimage. | Only Falcon-512 and SLH-DSA-SHA2-128s. A new algorithm needs a new registry. A later verifier that takes another key encoding can't be proved broken. |
| C2 Freeze by proof | Anyone commits, then a block later shows a signature the verifier accepts under a canary key (any message). The verifier is frozen for good, for every Seal. | **A secret break:** someone who finds a flaw and attacks Seals directly instead of proving it isn't stopped until someone reproduces it on a canary key. Until then holders rely on the box (3 days then; now the wait each holder picks, 3 to 30), their alarm and their watchtower. A flaw that only works on some keys is still provable (any index, any message), but one that only works on keys of a special form may not be. |
| C3 Bounties | `fund(verifier)` adds ETH to that verifier's bounty; the prover is owed it (`claim`). Per verifier, so a fake listing can't drain real bounties. Commit-reveal stops mempool copying. | Launches empty (owner's decision, 2026-12-06); anyone, including the treasury, can add later. ETH on a verifier never proved broken stays in the registry. |
| C4 Open listing | Anyone lists a verifier (30-day wait, during which a proof kills it). Nobody is moved; holders opt in. New Seals start on launch verifiers only. | Holders must judge new verifiers themselves (the wallet app should warn). New Seals can't start on a newer verifier; they opt in after creation. |
| C5 Watchtower | A holder pre-signs an alarm (it names only the epoch) and hands it to anyone. It can only sound the alarm. | It goes stale when the keys change; the holder hands over a fresh one. |

### The deploy script (2026-12-06)

`script/DeployQuantumBoys.s.sol`, tested in `test/Deploy.t.sol` (28 tests) and rehearsed end to
end on a local chain (`script/rehearse-local.sh`). It replaces the v1 drafts in
`audit/deploy-drafts/`, which targeted the council design.

The treasury Seal needs a signature from each treasury key over addresses that follow from the
deployer's nonce, so the launch is plan (sends nothing, writes the 61 bytes to sign), sign
offline, run, re-check. forge runs the whole launch in a simulation first and sends nothing unless
every check passes. The checks are listed in the README (Deploy).

Rehearsal (local chain, `--slow`, 8 transactions, all succeeded, 18.97M gas used): the treasury's
backup key was a fresh OpenSSL SLH-DSA key, its signature over `sign-this.bin` was checked by the
real SLH-DSA verifier inside `createSeal` (6.34M gas with the Falcon stand-in's 4M); the live
re-check passed; two Boys sold on the live contracts: the one minted into the treasury was sealed,
the other not; the canary got exactly 2/512 ETH and the treasury the rest; after the sale, the
re-check refused with `FRESH=true` ("QuantumBoys already used") and passed with `FRESH=false`.

Rehearsal again with the real Falcon verifier (later on 2026-12-06, once the wallet's key tool
existed): the treasury's main key was a fresh Falcon-512 key from `../wallet/cli.js`, and its
signature over `sign-this.bin` was checked by the real ZKNox verifier inside `createSeal`; the
backup key was again a fresh OpenSSL key. 8 transactions, all succeeded, **20.01M gas used**
(forge's pre-send estimate, with its margin: 26.97M). The live re-check and the trial sale passed
as before. `DRY_RUN` is no longer used by the rehearsal.

Each of the script's 36 checks was removed in turn (the same method as the box's mutation run) and every removal was caught by a test in `Deploy.t.sol`: 36 of 36.

After the canary ladder was dropped (see "No canary ladder" below), the launch is 7 transactions:
rehearsed again with both real verifiers, all succeeded, **18.59M gas used** (forge's estimate:
24.68M); the treasury got all of the trial sale's 0.03 ETH. The script's 3 canary checks went with
it; the other 33 were removed in turn again and each was caught by a test: 33 of 33.

| What it can't do | Why, and what covers it |
| --- | --- |
| Prove this repository is the audited one | It compares deployed code with this build. Deploy from the commit the auditors signed off. |
| Rehearse with the real treasury keys | Closed locally: the rehearsal now signs with the wallet's key tool and checks with the real Falcon verifier. Still to do: a test-network run with the real treasury keys and the offline signing machines. |
| Check who holds the treasury keys | Off-chain. The backup key should be kept apart from the main key. |
| Undo a stopped run's later contracts | If a run stops after the treasury Seal, running it again deploys the renderer again (QuantumBoys comes last, so it exists only once the run is complete). A renderer left by the stopped run stays on chain, unused: only the one QuantumBoys points to counts, so announce only the addresses the re-check prints. The four signed-for contracts and the treasury Seal are kept, never duplicated. |
| Stop someone submitting the treasury's signatures first | Anyone can, once they are public; that creates the same Seal, and the script keeps it. If it lands between the factory and the script's own `createSeal`, that transaction fails; run again. |

**Still needed before launch:** a test-network rehearsal with the real treasury keys, the final art, and the audit (including both verifier libraries, the deploy script, and the wallet with its cryptography packages). The SLH-DSA-SHA2-128s verifier is now in (`src/verifiers/SlhDsaVerifier.sol`, about 2.04M gas per check), and so is the holder wallet (below).

### No canary ladder (2026-12-06)

The owner dropped the canary ladder from the launch ("ladder only"): no 1/512 ETH cut, no canary
contract, no rungs in the art. The registry's canary keys, which freeze a broken verifier, stay.

- `QuantumBoys`: no `canary`, `CANARY_CUT`, `canaryOwed` or `fundCanary`; the constructor takes no
  canary; `withdraw` sends everything except listing proceeds to the treasury. The renderer no
  longer takes the fallen-rung mask (no chest diamonds, red tint or "Canary Rungs Fallen" trait).
- The deploy script no longer deploys or checks the canary (7 transactions); its trial sale now
  requires the treasury to get all of the money.
- Tests: the canary tests went (175 to 168); the money tests and the invariant now say all of the
  sale money is in the treasury or waiting for it. The SLH-DSA end-to-end fixture was re-signed
  with OpenSSL because the test contracts' addresses moved.
- `canary/` is left as it was, outside the launch.

### The holder wallet (2026-12-06)

`../wallet/`: a web page (plain files, no build step, no server of its own) that makes a Seal's
two keys in the browser, creates the Seal, and drives every action (the box, both-keys actions,
alarm, watchtower file, recovery and its cancel file, key changes, mint, seal, send, list, buy),
plus `cli.js`, an offline key tool the treasury signs the launch with. Cryptography comes from four
pinned `@noble` packages (`vendor/LOCK.json`): Falcon-512 and SLH-DSA-SHA2-128s from
`@noble/post-quantum` 0.7.1, scrypt and Keccak from `@noble/hashes`, AES-GCM from `@noble/ciphers`.

How it answers the design findings:
- **Signing the wrong thing** (`web-signer-in-pq-trust-path`): before any key signs, the wallet
  computes the digest and also asks the contract's own view (`executeDigest`, `createDigest`, …);
  it refuses on a mismatch. It also checks the signer is that Seal's main or backup key, and that
  both verifiers are launch verifiers of the right algorithm and not frozen.
- **Boys sent to an uncreated Seal** (finding 8): the page won't mint, move or buy a Boy into a
  Seal until the Seal exists on chain; it shows an uncreated one as "not created yet".
- **A hostile recovery** (finding 6): the page shows a pending recovery with a "stop this
  recovery" button, and makes a pre-signed cancel file for a watchtower.
- **Orders the holder didn't make:** waiting orders not made on this device are shown in red,
  next to the alarm.
- **Keys at rest:** the main key in a file locked with scrypt (N = 2^17) and AES-256-GCM, with
  the key's public details bound in; the backup key as an 84-character code with a checksum, shown
  once and checked back before the Seal is made. The page's content security policy lets it load
  only its own files and talk only to a node on the same machine (otherwise it uses the browser
  wallet).

Tested: 16 unit tests (`test/core.test.js`: the ABI encoder against `cast`; the Falcon conversions
against the deploy script's Solidity ones on NIST's vectors, byte for byte, and every encoding the
verifier refuses; noble against NIST's Falcon vectors and OpenSSL's SLH-DSA signatures; the key
file and backup code) and 13 against a local chain with the launch deployed by the real deploy
script and the real verifiers (`test/e2e.test.js`: every action above, and every digest the wallet
computes equals the contract's view for random inputs). All pass. The page's main flows were also
tried by hand in a browser on a local chain.

| Limit | What it means |
| --- | --- |
| `@noble/post-quantum` is not independently audited | Its authors reviewed it themselves. The audit should cover it. |
| Falcon signing makes no side-channel claim | Falcon signing uses floating point; this implementation doesn't claim to resist timing or power analysis. A shared or compromised machine is the bigger risk in practice. |
| The browser is in the trust path | A malicious extension or a compromised machine sees the keys while they are open. The treasury should sign with `cli.js` on offline machines instead. |
| Not part of the 86-agent review | Only its own tests and the hand run cover it so far. |

### Layered art (2026-12-06)

The owner will supply original art as layers that combine ("Layers that combine"; build approved
with "Yes, start it"). Dormant Boys are drawn grey and show their colours on hover or tap. Until
the files arrive, simple robot layers made by `art/make_standin.py` stand in.

- **`art/build_art.py`** (standard library only) packs `art/layers/` into one file,
  `art/build/art.bin`. It cleans each SVG: no scripts, event handlers, `foreignObject`, links,
  external references, entities or CSS @-rules (refused, with the file named); editor data and the
  XML declaration dropped; each piece's ids and CSS classes renamed so layers can't clash. PNGs go
  in as data URIs. It then picks 512 different combinations by weight, keeping `rules.txt`, with a
  random generator seeded from the files themselves, so the list is fixed and public before the
  sale. 23 tests (`art/test_build_art.py`).
- **Storage:** the deploy script stores the file in data contracts (24,575 bytes each, code
  starting with STOP so they can't be called), then the renderer, whose constructor checks the
  whole file: the hash, every table and string in bounds, names that can't break the JSON, every
  combination pointing at a real piece. Nothing can change the art afterwards.
- **Who gets which Boy:** Boy `id` gets combination `(id - 1 + offset) % 512`, where the offset
  comes from the reveal seed. That is a shift, so no two Boys share art, and nobody knows at mint
  time which Boy gets which.
- **Renderer** (`src/QuantumBoysRenderer.sol`, 9,256 bytes): the owner's art exactly as the
  layers draw it, with nothing added. Before the reveal, the owner's picture (or the most common
  Boy blurred, if there is none); dormant, the Boy through a grey filter, plus an `animation_url`
  page (HTML and CSS only, no script) that shows the colours on hover or after a tap; sealed, in
  colour. (A first version drew a glowing frame and crystals from the Seal's address on sealed
  Boys; the owner turned it down, so it and the Seal-address input to the renderer are gone.)
- **Deploy script:** refuses a file that isn't art, art with two alike Boys, and the stand-in on
  mainnet (on test networks only with `ALLOW_PLACEHOLDER_ART`); after deploy it checks the renderer
  holds exactly this file and each data contract matches it byte for byte, and in the trial sale
  draws the Boy with the most to draw, dormant and sealed, within one transaction's gas.
  Each of the script's 39 checks (9 of them new, on the art) was removed in turn and a test failed
  for the right reason; the check that the biggest Boy draws within one transaction's gas needed a
  new test (`test_refuses_artTooHeavyToDrawInOneTransaction`, art whose every piece points at one
  16 KB drawing), since no art small enough to test with reaches the cap.
- **Found on the way: a false alarm from partial rebuilds.** The deploy script compares the
  deployed code with the artifacts in `out/`. After a change to one file, forge recompiles only part
  of the project, and with `via_ir` the renderer compiled inside that partial job can differ from
  its artifact in `out/`; the checks then refuse a correct launch with "code differs from this
  build". It fails safe, but after the transactions are sent. The launch steps and
  `rehearse-local.sh` now start with `forge build --force`. The audit may want the comparison made
  against a fresh deployment of the script's own bytecode instead.
- **Tests:** `test/Renderer.t.sol` (15: every Boy's pieces, the shift is one-to-one, the four looks,
  files cut at other sizes draw the same, each refusal) and `test/ArtBuild.t.sol` (3, run on
  whatever is in `art/build`), plus a heavy-art test in `Deploy.t.sol`. All 193 contract tests and
  the wallet's 29 pass, and the local rehearsal passes: 8 transactions, about 23M gas with the
  stand-in art.

| Open | What it means |
| --- | --- |
| The owner's layer files | Then run the build, `forge test --match-contract "ArtBuild\|Previews"`, and look at the previews. |
| Hover and tap on real devices | Tested as markup only. Check the hover page on iOS Safari and Android Chrome, and that OpenSea plays `animation_url` for a Boy on a test network. |
| The SVG cleaning | **Answered 2026-12-06:** a review got scripts and outside requests through it (QB-1 to QB-3). Fixed the same day; see "Fused audit attempt and Monte Carlo" below. The external audit should attack the new allow-lists. |
| Not part of the 86-agent review | The renderer, the art builder and the deploy script's art checks are covered only by their own tests and the check-removal run so far. |

### Fused audit attempt and Monte Carlo (2026-12-06)

The owner asked for a multi-agent audit with the method of their own "quopull-audit" skill, and a
Monte Carlo. What happened, plainly:

- **The multi-agent audit did not run.** All 24 specialists were stopped by the model's safeguards
  before returning anything (the error named `reasoning_extraction`; the three agents whose
  prompts did not carry the skill's "write out your thinking in marked form" protocol finished).
  So the contracts, the wallet, the deploy script and the tests were **not** reviewed by that run.
  `FUSED-AUDIT-2026-12-06.md` says so at its top, and its completeness section lists what a rerun
  must cover (125 entry points, 9 prompts nobody had).
- **One agent, the lead, reviewed the art cleaner alone and broke it** (QB-1 to QB-4 in that
  report): the cleaner refused nine element names and let every other through (`div`, `img`,
  `Script` with a capital), checked only three kinds of setting (so `src` and animations that
  rewrite an `href` passed), and missed other spellings of `url(`. In the hover page, which is
  HTML, such art would have run script or called another server, for good, since the art can't be
  changed after launch. It needed a hostile file among the owner's layers.
- **Fixed the same day:**
  - `art/build_art.py` now works from lists of what IS allowed (elements, settings, CSS functions,
    simple CSS selectors) and refuses everything else by name; animations, backslashes, `//`,
    address schemes and comments inside values are refused; a link is allowed only where it can
    only point inside the file (or, on `image`, be an embedded picture).
  - `--check ART_FILE` reads any finished art file and applies the same lists with nothing
    forgiven (also no comments, processing instructions or CDATA, and a layer's CSS must stay
    under its own class). Every build runs it on its own output; `rehearse-local.sh` and the
    launch steps run it on the file about to be launched.
  - The hover page now starts with a Content-Security-Policy (`default-src 'none'; style-src
    'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'`). Checked in a browser: a
    script planted in a copy of the page ran without that line and did not run with it; the real
    page still goes from grey to colour on a tap, with no errors.
  - Tests: 7 new builder tests (30 in all), each attack case confirmed to FAIL against the cleaner
    as it was; the stand-in art builds to the same bytes as before.
- **Monte Carlo** (`montecarlo/RESULTS.md`): a million random actions against the contracts (no
  sealed Boy moved without its Seal in 57,414 attempts; no order ran early, in a lockdown or after
  an alarm; money exact); the reveal is uniform over the 512 shifts; the art picker always gives
  512 different Boys that keep the rules, with weights honoured only approximately; and a model of
  a thief holding one key shows the box protects holders who look daily or have something watching
  their Seal, and few others. No watcher or alert service exists in this repository.

| Open | What it means |
| --- | --- |
| The 24-specialist review | Done on 2026-12-07 (run 2, below). |
| A watcher / alert service | The wallet makes the pre-signed alarm file; nothing watches a Seal. Without one, the model gives a weekly-checking holder about a 2 in 3 chance of losing a race to a main-key thief. |
| Weights are approximate | A piece asked for at 41 Boys came out between 35 and 60. If the owner wants exact counts, the picker must change. |
| The Monte Carlo of the contracts leaves out | recovery, freezing a verifier, the real verifiers, a hostile receiver. |

---

### Fused audit run 2 (2026-12-07)

The owner said "Yes, rerun it". All 24 specialists returned (in two parts, after a server
overload stopped 9 of them the first time). Every medium-or-worse finding went to three
independent checkers. 17 new findings survived (QB-5 to QB-21); 2 were refuted. Report:
`FUSED-AUDIT-2026-12-06-run2.md`. Nobody found a way to move a sealed Boy without its Seal or to
forge or replay a signature through the adapters; the two vendored signature libraries were again
not reviewed (A8).

Each fix below has a test that fails when the old code is put back (checked one by one on
2026-12-07).

| # | Finding | Status | Test |
| --- | --- | --- | --- |
| QB-5 (high) | A buyer's contract could call `withdraw()` when the Boy arrived and send the seller's price to the treasury, leaving the seller an IOU the contract couldn't pay | **Fixed.** `buy` moves the Boy and pays the seller (or sets the price aside) before it calls the buyer; one transient lock across `mint`, `buy`, `withdraw`, `claimProceeds`. The invariant handler now also buys through a contract that tries this. | `test_buy_buyersCodeCantSendThePriceToTheTreasury`; the Monte Carlo's money check catches the old code |
| QB-6 | A stolen backup key could sound the alarm again in front of every both-keys rescue (each alarm moved the epoch), then take the Seal after 7 days: one key beat two | **Fixed.** The alarm sounds once and holds until a recovery or both keys lift it; a repeat is refused (`AlreadyLocked`). | `test_stolenBackup_secondAlarmRefused_soTheOwnersAnswerLands` |
| QB-7 | `cli.js` signed any Quantum Boys-shaped digest, so a swapped `sign-this.bin` could get both treasury keys to sign a takeover | **Fixed.** The key tool rebuilds the launch message from the chain id, deployer, `PLAN_NONCE` and both public keys, prints every address, and signs only that; `check-launch` does the same before an OpenSSL signature. A plain Quantum Boys message is refused (`--raw` signs anything, with a warning). The rehearsal and the wallet's live tests sign this way. | wallet `core.test.js`: "the launch message is rebuilt ... a wrong one is refused"; `rehearse-local.sh` |
| QB-8 | `--check` removed CSS comments before checking, without knowing about CSS strings, so hidden live CSS passed | **Fixed.** `--check` accepts a layer's CSS only in the exact form the builder writes. | `test_check_refuses_css_hidden_from_it` |
| QB-9 to QB-13, QB-18, QB-19, QB-21 | The wallet: an unpinned factory, live orders shown as "Dead", "No orders waiting" when the read failed, no way in with only the backup code, refusing to load after a freeze, fees not shown, Buy re-reading the price, wrong advice on stopping a recovery | **Fixed.** Factory, template and registry pinned per network (a pasted deployment shows them, with a warning); an order it can't read is "live, contents unknown"; a failed read says so in the panel (reads in block ranges, a refresh button, "last checked"); "Use my backup code only" (finds the Seal, sounds the alarm, makes the watchtower file, starts a recovery after sounding the alarm); a frozen verifier is a warning and recovery can move to any trusted verifier, an SLH-DSA main key included; fee, payee, relayer and deadline on every order card; Buy sends the price the buyer confirmed; "Take back my Seal" (cancel the recovery, new backup key, lift the lockdown, as one both-keys action); corrected texts. Also H-9 (box orders name the sender as relayer), H-19 (checksums), H-20 (orders remembered before sending), H-21, H-23. | wallet: 25 unit tests, 17 live-chain tests (4 new: pins, backup-code search, recovery with alarm then take-back, a Falcon freeze) |
| QB-14 | A canary proof's commitment had to be only one block old, so whoever delayed the honest reveal by one block could take the bounty | **Fixed** (bounties launch empty, A3): a proof is revealed at least 32 blocks after its commitment (`PROOF_DELAY`). | `test_prove_aDelayedHonestRevealStillWins` |
| QB-15 | An action run inside another action of the same Seal kept its approvals alive after it ended | **Fixed.** An action can't start another action of the same Seal (`Busy`). | `test_action_cantRunAnotherActionOfTheSameSealInsideIt` |
| QB-16 | Whoever builds the reveal block (not only its proposer) can choose which Boy gets the rarest art | **Kept as a known limit, the owner's decision (2026-12-07).** The block-hash reveal stays, written in the README. The reveal block is now 70 blocks after scheduling (was 5), past the proposers Ethereum names in advance, so whoever schedules it can't also pick who builds it. Not taken: Ethereum's own randomness, an outside randomness service, a secret committed before the sale. | `test_reveal_scheduledPastTheProposersKnownInAdvance` |
| QB-17 | Listings priced before the reveal stayed buyable once the result could be computed | **Fixed.** A listing made before the reveal ends when the reveal is scheduled; nothing can be listed until the reveal. | `test_listing_blindListingsEndWhenTheRevealIsScheduled` |
| QB-20 | One wei sent to QuantumBoys' future address made the launch script refuse to launch | **Fixed.** Fresh means "nothing minted"; the trial sale counts stray ETH. | `test_check_strayEthDoesNotStopTheLaunch` |
| H-6 | `buy` could send a Boy to the Seal template, where it is stuck | **Fixed** (refused, as `mint` already did). | |
| H-7 | The renderer's comments promised the removed frame and crystals; the on-chain description said "Sealed while it sits in a Seal" and "hover to see colours" | **Fixed.** Description now: Sealed while in a Seal whose check has not been proved broken; "once revealed, hover or tap". The owner may reword it before launch; it can't change after. | |
| H-16 | Clearing one bit in the stand-in art launched the robots on mainnet | **Fixed.** The script knows the stand-in's hash without the flag and refuses it on mainnet. | `test_refuses_standInArtOnMainnet_withItsMarkCleared` |
| R-1 | A hand-made art file could add a layer named "State" | **Fixed** in `--check` and in the renderer's constructor: no "State" or "Revealed", no two layers with one name. | `test_check_refuses_reserved_and_repeated_layer_names`, `test_refuses_reservedOrRepeatedLayerNames` |

Lead 13, in part: the README said every launch-script check had been removed in turn and caught,
but 19 of the script's 59 checks had not been. 17 now have tests: 8 new tests in `Deploy.t.sol`,
most of which fake a bad answer, because with this code those checks always hold. Each of the 17
was then removed in turn and caught (2026-12-07). The other 40 were removed in turn again the
same day and all 40 were caught. The last 2 check the script's own arithmetic, and no test can
trip them without changing the script. Still open from lead 13: masked renderer immutables,
extra launch verifiers in the registry constructor, checks that compare a value with itself.
Lead 12 (how the biggest Boy's gas is measured) is also still open.

Left as known limits, recorded in `KNOWN-STATE.md` (A17 to A21): a main-key thief can void one
both-keys action by queueing first (the owner sounds the alarm first); a lockdown never expires on
its own; two holders of one backup key can restart each other's recovery; the 10-per-wallet cap's
side effects (D7); the reveal block's builder. Not yet addressed from sections 5 and 6 of the
report: H-2 to H-5, H-10, H-11, H-13 to H-15, H-17, H-18, H-22, the builder's machine-dependence items,
and the leads (decide, test or document each before the external audit).

---

### Outside audit 1 (2026-12-07)

The first audit from outside: an AI audit service (four agents, one each for math, permissions,
economics and control flow, and a judge that reproduced, merged and ranked their findings) read
the public repository at `fa5c7ff`, the freeze of 2026-12-07, and was asked to look hardest at the
post-quantum path. Report: `OUTSIDE-AUDIT-1-2026-12-07.md`. 1 medium, 2 low. Its judge read both
launch verifiers and the libraries under them against Falcon round 3 and FIPS 205 and found no
forgery flaw in them.

| # | Finding | Status | Test |
| --- | --- | --- | --- |
| OA-1 (medium) | The canary freeze catches only forgeries made from nothing on a random key. A break that starts from a holder's real key or one of their published signatures (a message not fully bound, the secrets of one real signature reused, NTRU key recovery) can't be shown on a canary, so nobody can freeze the verifier: forged orders run after 3 days for every holder who isn't watching. This is A2's reopen condition. | **Kept as a known limit, the owner's decision (2026-12-07), with a holder-chosen wait added.** The canary stays as it is and the docs say what it can't catch (README step 8, the registry's NatSpec, KNOWN-STATE A2). Each holder now picks their Seal's wait for main-key orders, 3 to 30 days (7 suggested), so a forged order sits in public as long as the holder wants, for the backup key's alarm; the extension is to watch Seals and sound a holder's pre-signed alarm. Not taken: witness keys (real keys from a ceremony, private halves destroyed), because whoever kept one could freeze a verifier at will and the owner had nobody independent to share them with. | `test_wait_theHolderChoosesIt`, `test_wait_outsideThreeToThirtyDaysIsRefused`, `test_wait_bothKeysSignIt`, `test_wait_bothKeysChangeItAtOnce`, `test_wait_shorteningWithTheMainKeyWaitsTheCurrentWait`; wallet: "the wait a holder picks", "both keys change the wait at once" |
| OA-2 (low) | `minGas` was checked once, before the CALL's own costs and the copy of the call's data, and not again for later calls, so a call could start with less than the signed floor (189,553 of 200,000) and the action still counted | **Fixed.** Checked before each call, after its data is copied, with room for the CALL itself (40,000) and the 1/64 it keeps back. `minGas` now means "each call starts with at least this much". The wallet sends 0, which asks for nothing. | `test_gasFloor_run_theCallGetsMinGasAtTheLowestLimit`, `test_gasFloor_bothKeys_bigDataAndEveryCall`, `test_gasFloor_zeroAsksForNothingExtra` |
| OA-3 (low) | An alarm that had stopped counting (its backup verifier frozen) came back when the holder moved the backup key to a sound verifier; a stolen backup key's alarm also outlived the key's replacement | **Fixed.** A new backup key ends the alarm, as a new main key already did, and both say so (`LockdownEnded`). A main-key order can reach `setBackup` only while no alarm holds. | `test_forgedAlarm_staysDeadAfterTheBackupKeyMoves`, `test_stolenBackup_replacingItEndsItsAlarm`, `test_keyChangeWithoutAnAlarm_endsNone` |

Each test above fails on the old code (checked 2026-12-07), and the auditor's own two proof tests
pass on the fixed code. Each new line was then removed or broken in turn (10 ways: the floor
checked at zero, no room for the 1/64, no room for the CALL, the check before the data copy, no
check, and five ways for the alarm and its event) and a test caught every one; the data-copy one
needed the big call moved last, where the gas limit is tight.

The holder's wait was checked the same way: 14 ways, all caught. In the Seal: `queue` ignores the
wait; `initialize` doesn't set it; no lower limit, no upper limit, anyone may change it, a change
does nothing, no `OrderDelayChanged` event, the wait isn't stored. In the factory: no limits at
creation, no lower limit, no upper limit, the keys don't sign the wait, the factory sets a
different wait. In the launch script: the check of the treasury's wait (60th check) skipped.

After the fixes and the wait: 224 contract tests, 32 art builder tests, 44 wallet tests (26 unit,
18 on a live local chain with the real verifiers) and the local launch rehearsal (23,300,770 gas
in 8 transactions) all pass. Sizes: Seal 13,298 bytes (was 12,795), SealFactory 3,956 (was
3,122), its deploy code 17,771 (was 16,536). The wait takes one more storage write when a Seal is
created (about 25k gas); it shares a slot with the alarm flag, so sounding the alarm now costs
about 20k less.

### The collection's fee (owner change, 2026-12-07)

Not a finding: a feature the owner asked for after the second freeze, so outside audit 1 and the
re-audit of `8a7963f` do not cover it. Every sale in the built-in market pays 10% (`FEE_PERCENT`,
rounded down) to a `RoyaltySplitter` that `QuantumBoys` makes in its constructor; the seller gets
the rest. Anyone can pay the splitter out: half to the treasury Seal, half to the artist's Seal
(the odd wei to the treasury). Other markets are asked for the same 10%, to the splitter, through
EIP-2981 (`royaltyInfo`); they may ignore it (KNOWN-STATE A22). The treasury buys Boys with its
half by hand, with its own keys (A24).

What was checked, each with a test:

| Risk | How it is met | Test |
| --- | --- | --- |
| The fee or the seller's share is wrong | `Math.mulDiv(price, 10, 100)`, seller gets `price - fee`; no fee call for a fee of 0 | `test_fee_theSellerGets90AndTheSplitter10`, `test_fee_roundsDown`, `test_fee_aSealSellerGets90Too`; invariant `invariant_feesAreExact` |
| A fee that can't be delivered is lost | The splitter takes any ETH (empty `receive`); a failed send stops the sale | `test_fee_undeliveredStopsTheSale` |
| The fee mixes with the mint money | `withdraw` still sends only mint money | `test_fee_withdrawSendsOnlyTheMintMoney`; invariant `_saleMoneyIsExact` |
| Another market pays with 2,300 gas (`transfer`) | Empty `receive`: nothing to run | `test_royalty_arrivesEvenWith2300Gas` |
| The payout is split wrong, or stuck | Fixed addresses, no owner; one payout pays both or neither; the transient lock stops a re-entered payout | `test_split_halfToEachAndTheOddWeiToTheTreasury`, `test_split_refusedPaymentStopsIt`, `test_split_cantRunInsideItself`, `test_splitToken_halfToEach` |
| The artist's half goes nowhere before the artist acts | It goes to the Seal address the artist's two public keys make (CREATE2); ETH waits there until the artist creates the Seal | `test_split_theArtistsHalfWaitsForTheirSeal`; wallet live test "the artist's keys from the key tool open as the page opens them" |
| The artist is someone else's contract | The constructor takes only a Seal or an address with no code yet | `test_constructor_theArtistIsASealOrItsAddress` |
| The launch wires the wrong artist | The launch script works out the artist's Seal from the artist's keys, refuses keys of the wrong size or the treasury's own keys, and checks the live splitter's code and both addresses | `test_refuses_anArtistOnTheTreasurysKeys`, `test_check_catchesAFeeSplitterThatIsNotThisBuildOrPointsElsewhere`, the key-shape cases |

Each new line was then broken in turn, 30 ways, and a test caught 29 at once. In `QuantumBoys`: no
fee taken; the seller gets the whole price; the fee not sent; the splitter called for a fee of 0;
an undelivered fee ignored; a refusing seller owed the whole price; a 1% fee; the royalty paid to
the Boys contract; the royalty asked is the whole price; EIP-2981 not announced; a zero artist
taken; an artist that is other code taken; the artist's half sent to the treasury. In the
splitter: all of it to the artist; the halves swapped; a refused payment to either ignored; no
lock; nothing to split not refused (ETH and tokens); all tokens to the treasury; the artist's
tokens not sent; no `Split` event. In the launch script: either artist key's size not checked;
the artist allowed the treasury's keys; the splitter's code not compared; its wiring not checked;
the plan's artist set to the treasury; the launch paying the treasury as artist.

The one that got through ("an artist that is other code is taken") showed a fault in the test
tool, not in the contract: **with Foundry 1.8's default `dynamic_test_linking = true`, a test that
does `vm.expectRevert(...)` then `new X(...)` stops at that expected revert and passes, and none
of its later lines run.** `new` becomes a `deployCode` cheatcode call, its revert ends the test
function, and the test counts that as the revert it expected. Four tests had lines that had never
run: `test_constructor_checksItsAddresses` (only the first of four refusals ran: a renderer with
no code, an empty sale window and a treasury that is not a Seal were never tried there),
`test_constructor_theArtistIsASealOrItsAddress` (only the first of three), the registry's
`test_constructor_rejectsBadInput` (only the first of five) and the renderer's
`test_refuses_piecesThatDontAddUp` (only the first of five). `foundry.toml` now turns it off, so
every line runs. All their lines then pass but one: the new artist test made the same Seal twice,
fixed. With it off, the surviving break fails its test.

Then every check those four tests were meant to cover was broken in turn, 13 ways, and a test
caught each: in `QuantumBoys`, a factory or a renderer with no code, an empty sale window, a
treasury that is not a Seal, an artist that is other code; in the registry, launch lists of
different lengths, an unknown algorithm, a verifier listed twice or with no code; in the renderer,
any piece size, the wrong number of pieces, a piece of the wrong length, art with the wrong
hash.

After the fee: 239 contract tests, 32 art builder tests, 47 wallet tests (27 unit, 20 on a live local chain with the real verifiers, one of them
the artist opening the key tool's keys as the page does) and the local launch
rehearsal (23,795,035 gas in 8 transactions; a 1 ETH resale paid the seller 0.9 and the
splitter 0.1, and the payout 0.05 to each) all pass. Sizes: QuantumBoys 11,490 bytes (was 10,995), its deploy
code 14,556 (it makes the splitter); RoyaltySplitter 1,280. Buying a listed Boy costs
113k (was 103k): one more call, to the splitter. The linter's notes on the splitter
(no zero-address check in its constructor; an event after an external call) are met elsewhere:
`QuantumBoys` checks both addresses before it makes the splitter, and the lock stops a payout from
running inside itself.

## Fix before launch, in priority order (as found in v1)

Nothing in `QuantumBoys`, `SealFactory` or `Seal` can be changed after deploy. Only the verifier pointer can change. So anything not fixed before the sale stays broken for the life of the collection.

### 1. Approvals let a "sealed" Boy move without Falcon (HIGH; Skeptic argues CRITICAL)
**What:**
- A Seal can `approve` or `setApprovalForAll` through one Falcon-signed `execute`. After that, the approved address moves the Boy with a plain `transferFrom`: no Falcon signature, and the nonce doesn't change.
- Approvals survive key rotation and recovery. Operator approvals also cover Boys sealed later.
- Throughout, the art says SEALED, and the on-chain description promises "Sealed Boys move only with a post-quantum (Falcon-512) signature".
- README step 5 (selling on marketplaces) needs exactly this kind of standing approval. Marketplace conduit admins (Seaport conduit controllers, Blur, LooksRare) are ECDSA keys.
- The handoff spec required "Sealing clears all approvals and operators", so this is a deviation from the spec.

**Proof:** `pocs/sealed-boy-moves-via-seal-approvals.t.sol` (4 tests). The invariant suite breaks the same rule (`invariant_DESIGN_sealedBoysLeaveOnlyViaExecute`).

**Tested fix:** override `_isAuthorized` so that when the owner is a Seal, only the Seal itself may move the Boy:

```solidity
function _isAuthorized(address owner, address spender, uint256 id) internal view override returns (bool) {
    if (sealFactory.isSeal(owner)) return spender == owner;
    return super._isAuthorized(owner, spender, id);
}
```

All 4 PoCs then fail, and 61/61 tests pass.

**Decision for the team:** with this fix a sealed Boy can't be listed while sealed. The holder unseals (one Falcon-signed transfer out) to sell, which matches the original spec. If you want selling while sealed, the reviewers suggest two options:
- allow exactly one admin-less exchange, fixed at deploy: Seaport 1.6 as the operator with no conduit, so every order still needs the Seal's Falcon (ERC-1271) signature
- keep approvals only for the length of one `execute` (transient storage)

### 2. Governance is a single point of failure (several MEDIUM findings; Skeptic: one HIGH root cause)
The verifier pointer is the only upgradeable part, and it is guarded by one governor Seal whose own signatures are checked through that same pointer. These proven findings share that root cause:

- **The known-answer test is a smoke test, not a security check.**
  - It only tries 3 fixed inputs. A backdoored verifier that defers to the real one on those inputs passes at propose and again at activate (`governor-backdoor-verifier-passes-kat`).
  - So does a verifier that ignores the public key (Cipher, `council-cipher.t.sol`), and one that fails open on malformed input or on out-of-gas (`kat-misses-fail-open-bug-classes`, `kat-negative-checks-fail-open-on-oog`).
  - The launch verifier gets no timelock at all (`launch-verifiers-and-kats-unbound`).
- **Only the address is pinned, not the code.**
  - An EIP-7702-delegated wallet or a proxy can pass the test and then swap its code (`verifier-code-not-pinned`).
  - Pinning the codehash alone isn't enough either. Prover showed verifiers with fixed bytecode that read a storage flag, a timer or another contract, and turn bad after activation.
- **A forgeable live verifier captures the governor too,** so the system can't fix itself (`live-verifier-forgery-captures-governance`). A broken verifier also freezes every Seal, the governor included (`bad-falcon-verifier-freezes-everything`).
- **The governor itself is weak:**
  - It is one key, where the spec calls for a post-quantum threshold (`single-key-governor-vs-spec-threshold`).
  - Its backup key alone captures governance in 7 days, and every sealed Boy by day 37 (Cipher and Prover).
  - The deployer holds an ECDSA window before `setGovernor` (`setgovernor-deployer-ecdsa-window`).
  - The "must be a contract" check accepts an ECDSA-controlled 7702 wallet (`governor-check-accepts-ecdsa-controlled-contracts`).
  - Stale proposals never expire (`proposal-no-expiry-activate-frontruns-cancel`).

**Fix direction (all three council reviewers agree):**
- Make the governor a post-quantum threshold (k-of-n, at least one SLH-DSA signer). Verify its signatures with immutable verifiers that don't go through this registry, and give it no single-key backup recovery.
- Set the governor in the registry constructor. Its address can be predicted, so there's no deployer window.
- Pin the verifier's codehash and reject 7702 and proxies.
- Turn the known-answer test into a committed test suite passed in calldata, with:
  - wrong-key probes
  - norm-boundary vectors
  - malformed encodings
  - the Seal's real 32-byte message shape
  - a gas floor, so that out-of-gas counts as failure
- Expire proposals.
- Give each Seal a per-Seal opt-out, either pinning its current verifier or opting in to upgrades.

### 3. The registry can't be deployed as written, and may not be patchable (MEDIUM)
- **Deploy:** the constructor runs 3 full verifications per algorithm and stores each full test signature, in one transaction. With real Falcon-512 and SLH-DSA sizes this goes over Ethereum's per-transaction gas cap of 2^24 = 16,777,216 (`kat-registration-exceeds-eip7825-gas-cap`). Forge's default 1.3× gas estimate makes this worse.
- **Patching:** a governor proposal runs 4 verifications in one transaction. Above about 4.9M gas per Falcon verify, the governor can never push a same-cost fix. From about 4.1M, the test's signature check is silently skipped (Skeptic, `council-skeptic-governor-propose-gas-cliff.t.sol`).

**Fix:**
- Measure the real NIST-format adapter's gas first, and make that number a deploy gate.
- Pass the test vectors in calldata and store only their hash.
- Register each algorithm in its own transaction.

### 4. No plan for a Falcon break (MEDIUM, Cipher)
- The SLH-DSA backup only covers a *lost* Falcon key. A Falcon forger replaces the backup in the same transaction that takes the Boys (`council-cipher.t.sol`).
- After a Falcon break there are only two outcomes, everything forgeable or everything frozen. Holders have no post-quantum way out.
- ML-DSA is lattice-based like Falcon, so it is not a hedge against a lattice break; only SLH-DSA is.

**Fix:**
- Store each main key as `(algId, keyHash)`, as the spec says.
- Add a fast, freeze-only `deprecate(alg)` behind the threshold.
- While Falcon is deprecated, the SLH-DSA backup can recover to a key of another algorithm after a longer delay.
- Pin the backup scheme to SLH-DSA-SHA2-128s. It is the only SLH-DSA parameter set practical to verify on the EVM.

### 5. Requirements for the Falcon adapter (deploy gate; the SLH-DSA adapter meets the same list, see the v2 status table)
These come from `verifier-boundary`, Cipher, `noncanonical-key-pinned-lockout` and `registry-verify-can-revert`. The adapter must:
- accept only the 897-byte NIST Falcon-512 key: header `0x09`, every coefficient < q, decoded strictly, one canonical encoding
- derive all key material (`ntth`) from `publicKey`, never from the signature
- accept one signature format, with an exact length
- return an explicit `false` on any malformed input, never revert or return short data. The registry's `try/catch` does not catch bad return data.
- be pure: no state, no environment opcodes, no external calls, no proxy, no 7702
- match EIP-8052's input format byte for byte, so the precompile swap is clean
- be tested against official NIST vectors, then audited by a third party

### 6. Recovery hygiene (LOW, cheap to fix)
- **Old signatures come back to life.** After recovery A→B→A, signatures key A made long ago are valid again. Add `keyHash` plus a monotonic key epoch to every signed digest (`key-change-no-epoch-revives-old-signatures`).
- **A watchtower can't hold a cancel.** A pre-signed `cancelRecovery` dies as soon as any other action uses the nonce. Add a cancel that doesn't depend on the execute nonce (`no-durable-recovery-cancel`, `rollback-erases-recovery-cancel`).
- **The backup key is never checked until it's needed.** Require proof of possession of the backup key at `createSeal` and `setBackup` (`backup-key-never-proven`).
- **A thief's recovery leaves a known backup in place.** `finishRecovery` should take a new backup hash, and the wallet should answer a hostile recovery with `setBackup`, not just `cancelRecovery` (Prover).
- **The Falcon key signs a bare 32-byte hash.** That is phishable if the same key is used in other tools. Domain-separate at the signature level, and use ERC-7739-style typed data for ERC-1271 (`bare-digest-signing-phishing`).
- **A relayer can make an action fail while still collecting its fee.** It does this by starving the action of gas. Sign a gas floor (`execute-signs-no-gas-limit`). Relayer-fee front-running is minor (`relayer-fee-frontrun`).

### 7. Sale, money and fairness (LOW)
- **Minters can pick their traits.** The seed `keccak(prevrandao, id, to)` is known inside the mint transaction, so a contract can mint and revert until it likes the result, or grind the `to` address. The README's claim that "only a block producer could nudge it" is wrong (`traits-choosable-by-any-minter`). Fix: set traits from randomness that isn't known at mint, such as a later block's hash or a one-time reveal.
- **"10 per transaction" isn't real.** It is 10 per call, and a contract can buy all 512 in two transactions (`mint-cap-is-per-call`). Decide whether you want a per-wallet limit; otherwise fix the docs.
- **The canary split depends on timing.** Shares are split when someone calls `fundCanary`/`withdraw`, not at mint. A rung that falls before the sweep gets nothing, and its share moves to the other rungs (`canary-share-split-at-funding-time`). Fix: send the canary its cut on every mint.
- **A zero share strands money.** With any rung share set to 0, the canary share can get stuck (`zero-share-rung-strands-canary-share`). Fix: require every share > 0. The planned 40/35/20/5 is safe.
- **Wrong constructor addresses can't be fixed.** A wrong but non-zero canary, renderer or treasury is accepted and can never be changed. An EOA canary even makes `tokenURI` revert (`quantumboys-constructor-accepts-unusable-immutables`). Fix: sanity-check them in the constructor and the deploy script.
- **The canary points aren't re-derived anywhere.** Nothing re-derives them from "Quantum Boys Canary v1" (`nums-provenance-not-enforced`). The deploy script should recompute them.
- **The canary has edge cases worth documenting:**
  - a reorg can make a commit tie (`canary-commit-tie-reorg-front-run`)
  - once rung 4's key is revealed, its Ethereum address is public and anything sent there is lost (`rung4-address-sweepable`)

### 8. Seals made before they exist (LOW)
- **They emit no event.** A Boy sent to a predicted Seal address before the Seal exists turns "sealed" with no event (`counterfactual-seal-no-sealed-event`). Emit `Sealed` events or document it.
- **They can become unreachable.** If the Falcon key is lost before `createSeal`, or the address was computed from a bad backup choice, nothing can ever be deployed there and the Boys are lost (`counterfactual-seal-needs-falcon-to-create`, `sealaddress-predicts-uncreatable-seals`).
- **Other chains:** the same Seal address can be squatted on another chain (`crosschain-seal-address-squat`). Seals also can't receive ETH sent with the 2,300-gas stipend.

### 9. Docs and claims to correct
- README step 5: selling while sealed.
- "Nobody can redirect payments."
- `verify` "never reverts". It can revert on bad return data.
- "ML-DSA is a different family." It isn't, for this purpose.
- "About 71k gas to seal." That excludes the ECDSA-signed transfer.
- The prevrandao comment.
- "Sealed" shows up as a token trait, but it belongs to the holder's wallet (`sealed-state-trait-follows-holder`).
- Spec safeguards dropped without saying so: the checkpoint registry and the emergency freeze (`spec-safeguards-silently-dropped`). Decide whether to bring them back or state the change.

### 10. Art and legal
- **The renderer address is fixed, but its behaviour isn't guaranteed.** The final renderer must pass an acceptance check: no 7702, no external calls, no owner-settable data pointers. Otherwise "nobody can change the art" isn't true. A draft harness is in `deploy-drafts/test/acceptance/`.
- **Reference images:** the reference images in the project folder include screenshots of a well-known copyrighted character. The art can never be changed or taken down after deploy. **The final art must be original and cleared.**

### 11. Test gaps (mutation testing)
Several security checks could be deleted and no existing test would notice. Examples:
- the recovery digest's new-key binding
- the registry's fail-closed catch
- the execute nonce ordering
- the deadline check
- the canary commitment key

These mutation-killer tests catch them all, and pass on the current code. Move them into `test/`:
- `mutation-killers/MutationKillers.t.sol`
- `mutation-killers/MutationKillers2.t.sol`
- `mutation-killers/CanaryMutationKillers.t.sol` (goes in `canary/test/`)
- `mutation-killers/domain-separation-fields-unpinned.killer-tests.t.sol`

Also fix the vacuous registry constructor tests (`vacuous-registry-constructor-tests`).

---

## What held up
The reviewers checked 472 attack ideas that did **not** work. The council's Prover confirmed these properties against the code:
- **Seals are real.** `isSeal` only ever turns on. Every Seal is a factory clone, initialized once with a key whose possession was proven. There is no `DELEGATECALL` or `SELFDESTRUCT`, so a Seal's code can't change.
- **No replay.** The nonce goes up by exactly 1 per successful `execute`, so each signed action works at most once per chain and Seal.
- **No cross-purpose reuse.** The five signed digests use distinct tags plus chain id and address.
- **Key changes follow the rules.** A key changes only through a Falcon-signed `rotateKey` (with proof of possession), or through `finishRecovery` at least 7 days after the last start, with no cancel since.
- **The money is exact.** Canary paid + canary closed + canary owed = (1/512 ETH) × minted, exactly. Only the fixed canary and treasury ever receive ETH. The invariant suite held this across random sequences.
- **No reentrancy and no stuck treasury.** The nonce is spent before any external call, and a refusing canary never blocks the treasury.

Cipher's summary: *"The core cryptography is sound, and every other gap is fixable."* The issues are at the edges: approvals, governance, the verifier boundary and recovery.

## Disputed severities (council)
| Finding | Skeptic's verdict | Council view |
| --- | --- | --- |
| Approval bypass | high | Skeptic: **critical**, because it is the default state for every seller. Prover: high, a spec deviation. |
| Governor findings | several medium | Skeptic: one **high** root cause |
| `kat-misses-fail-open-bug-classes` | low | Cipher: **medium** (compare CVE-2022-21449, where Java's ECDSA accepted r=s=0) |
| `primary-key-alg-hardcoded` | refuted | Cipher: valid-design/low. Skeptic: valid-design/**medium**, since it is the shared root of the freeze and the governor capture. |
| `no-unseal-delay-falcon-leak-instant` | not an issue | Skeptic: valid-design/low. One leaked Falcon key drains a Seal instantly, and the spec rates Falcon key leakage High. |
| `zero-share-rung-strands-canary-share` | low | Skeptic: info, since the planned shares are all non-zero |

## How to run the proofs
The proofs target the v1 draft, so run them against `audit/v1-draft/`: copy `audit/v1-draft/src` and `audit/v1-draft/test` into a scratch Foundry project with this project's `foundry.toml` and `lib/` (v1 does not need `../vendor`). The files in `audit/pocs/` are written to sit in that project's `test/poc/`, with these exceptions:
- these go directly in `contracts/test/`:
  - `council-cipher`
  - `council-skeptic-governor-propose-gas-cliff`
  - `external-composability`
  - `governor-backdoor-verifier-passes-kat`
  - `governor-check-accepts-ecdsa-controlled-contracts`
  - `recovery-digest-newkey-unpinned`
  - `setgovernor-deployer-ecdsa-window`
  - `single-key-governor-vs-spec-threshold`
- `CanaryMutationKillers.t.sol` goes in `canary/test/`

Each attack proof **passes while the problem exists** and should fail once it is fixed. The invariant suite is `audit/invariants/QuantumBoysInvariants.t.sol` and takes about 4 minutes. Agent drafts of a deploy script and a renderer acceptance harness are in `audit/deploy-drafts/`. **Neither has been reviewed yet.**

## Limits
- All signature checks use a stand-in. The real ZKNox adapter and its gas are untested.
- Off-chain parts (the key-generating wallet app, relayers, the website) were reviewed as design, not code. The wallet app is now the trust root for key generation and the backup choice (`web-signer-in-pq-trust-path`, medium, valid-design). The wallet has since been built (`../wallet/`, see "The holder wallet" above) but has not been through this review.
- 16 lower-priority round-2 findings were not proof-checked. They are listed below.

---

## All proof-checked findings
| # | Severity | Verdict | Finding | File | Proof |
| --- | --- | --- | --- | --- | --- |
| 1 | high | proven | Approvals a Seal grants let its Boys move with no Falcon signature. They survive rotateKey and recovery, cover Boys sealed later, and the Boy still shows Sealed | QuantumBoys.sol | `pocs/sealed-boy-moves-via-seal-approvals.t.sol` |
| 2 | medium | proven | A malicious or captured governor can install a verifier that passes the known-answer test but accepts a magic signature, then take every sealed Boy after 30 days. Seals can't pin a verifier or opt out, so the only escape is an ECDSA wallet | VerifierRegistry.sol | `pocs/governor-backdoor-verifier-passes-kat.t.sol` |
| 3 | medium | proven | A Falcon verifier that passes the single KAT but rejects real signatures freezes every Seal forever, the governor included: both governance and backup recovery depend on the verifier being replaced | Seal.sol | `pocs/bad-falcon-verifier-freezes-everything.t.sol` |
| 4 | medium | proven | If the live Falcon verifier accepts forgeries, the attacker can forge the governor Seal as well, cancel every fix and rotate the governor's key, so the bug can never be repaired | VerifierRegistry.sol | `pocs/live-verifier-forgery-captures-governance.t.sol` |
| 5 | medium | proven | KAT registration does 3 full verifications and writes the whole KAT to storage in one transaction, which likely won't fit EIP-7825's 16,777,216-gas cap. The registry can't launch with a backup algorithm, a Falcon-only launch deadlocks, and ML-DSA or SLH 'f' backups can never be added | VerifierRegistry.sol | `pocs/kat-registration-exceeds-eip7825-gas-cap.t.sol` |
| 6 | medium | proven | The registry pins a verifier's address, not its code. An EIP-7702-delegated EOA, a proxy or a mutable verifier passes the KAT and the 30-day wait, then switches code with one ECDSA transaction | VerifierRegistry.sol | `pocs/verifier-code-not-pinned.t.sol` |
| 7 | medium | proven | The handoff spec requires the verifier pointer to be gated by a post-quantum threshold signature, but the code uses a single governor (one Seal, i.e. one Falcon key) that can never be changed | VerifierRegistry.sol | `pocs/single-key-governor-vs-spec-threshold.t.sol` |
| 8 | medium | valid-design | Falcon key generation, the backup choice and digest signing run in website-delivered code, so DNS, TLS and npm (all classical crypto) sit in every sealed Boy's trust path | Seal.sol | — |
| 9 | low | proven | The KAT counts an out-of-gas in a negative check as a correct rejection, so whoever picks the gas (a relayer of the governor's execute, or anyone calling activate) can slip a buggy or changed verifier past it | VerifierRegistry.sol | `pocs/kat-negative-checks-fail-open-on-oog.t.sol` |
| 10 | low | proven | The single-vector KAT can't detect error paths that fail open or bugs that sometimes accept forgeries, so a sealed Boy can move with an empty or brute-forced signature | VerifierRegistry.sol | `pocs/kat-misses-fail-open-bug-classes.t.sol` |
| 11 | low | proven | setGovernor's only check is code.length != 0. It accepts an EIP-7702-delegated EOA, an ECDSA Safe or forwarder, or even the unusable Seal implementation, despite the 'never a plain wallet' rule | VerifierRegistry.sol | `pocs/governor-check-accepts-ecdsa-controlled-contracts.t.sol` |
| 12 | low | proven | setGovernor is a separate post-deploy step that only the constructor's msg.sender can call. Until it runs, the deployer's ECDSA key is a master key over every Seal, and a salted or forwarded deploy disables it forever | VerifierRegistry.sol | `pocs/setgovernor-deployer-ecdsa-window.t.sol` |
| 13 | low | proven | The backup key is never proven, at createSeal or setBackup. A wrong, mis-encoded or substituted backup hash, or an encoding or parameter-set mismatch with the real adapter, is accepted silently, and recovery turns out to be dead only after the Falcon key is lost | SealFactory.sol | `pocs/backup-key-never-proven.t.sol` |
| 14 | low | proven | The relayer fee goes to whoever submits first. Copiers take it, and the honest relayer still pays for a full Falcon verify before reverting | Seal.sol | `pocs/relayer-fee-frontrun.t.sol` |
| 15 | low | proven | The QuantumBoys constructor only rejects zero addresses. A canary address that has no code or isn't the canary, a renderer or factory with no code, or a treasury that refuses ETH bricks tokenURI or minting, or strands or redirects money permanently, and with no owner it can't be fixed | QuantumBoys.sol | `pocs/quantumboys-constructor-accepts-unusable-immutables.t.sol` |
| 16 | low | proven | Nothing in the deploy or test pipeline recomputes the canary's 'nothing-up-my-sleeve' points from the phrase. A tampered rung_keys.json, or the test points with public keys, deploys a canary whose keys someone knows | Deploy.s.sol | `pocs/nums-provenance-not-enforced.t.sol` |
| 17 | low | proven | Any minter, not just a block producer, can choose a Boy's traits: the seed uses only values readable inside the mint transaction (prevrandao, next id, a recipient the caller picks) | QuantumBoys.sol | `pocs/traits-choosable-by-any-minter.t.sol` |
| 18 | low | proven | Boys minted or sent to a Seal's predicted address before createSeal become sealed when the Seal is created, but no Sealed or MetadataUpdate event is ever emitted, and they later emit Unsealed with no matching Sealed | QuantumBoys.sol | `pocs/counterfactual-seal-no-sealed-event.t.sol` |
| 19 | low | proven | sealAddress() returns addresses that createSeal will always refuse (FALCON backup, zero backup hash, or a backup alg with no verifier), so Boys sent there are stuck | SealFactory.sol | `pocs/sealaddress-predicts-uncreatable-seals.t.sol` |
| 20 | low | proven | Boys sent to a predicted Seal address before createSeal skip the key-typo check, and only the Falcon key can deploy the Seal. If that key is mistyped or lost first, the Boys are stuck even though a valid backup exists | SealFactory.sol | `pocs/counterfactual-seal-needs-falcon-to-create.t.sol` |
| 21 | low | proven | Signatures are bound only to the current keyHash, with no key epoch. If an earlier key becomes current again, its unsubmitted execute messages and every ERC-1271 signature it made become valid again | Seal.sol | `pocs/key-change-no-epoch-revives-old-signatures.t.sol` |
| 22 | low | proven | On other chains, whoever controls the deployer EOA's nonce can squat Seal addresses, because the implementation address depends only on CREATE nonces | SealFactory.sol | `pocs/crosschain-seal-address-squat.t.sol` |
| 23 | low | proven | The Falcon key signs a bare 32-byte digest with the domain tag hidden inside the hash, so any 'sign this hash' flow or reuse of the key in another app can produce a valid Seal execute or ERC-1271 order | Seal.sol | `pocs/bare-digest-signing-phishing.t.sol` |
| 24 | low | proven | Proposals never expire and anyone can activate them: a forgotten proposal can go live years later, and after readyAt a cheap activate can front-run the governor's slow cancel | VerifierRegistry.sol | `pocs/proposal-no-expiry-activate-frontruns-cancel.t.sol` |
| 25 | low | proven | The launch verifiers and KATs are whatever the deployer passes in: nothing ties alg 1 to real Falcon-512, a mock or Falcon-as-backup deploys cleanly, and the README plan leaves out the SLH-DSA/ML-DSA backup verifier | VerifierRegistry.sol | `pocs/launch-verifiers-and-kats-unbound.t.sol` |
| 26 | low | proven | keyHash pins the exact public-key bytes forever. A lenient adapter now, followed by a strict verifier later (which passes the canonical KAT), locks Seals created with non-canonical key bytes | Seal.sol | `pocs/noncanonical-key-pinned-lockout.t.sol` |
| 27 | low | proven | The canary share is split when someone calls withdraw()/fundCanary(), not at sale time. Money owed for Boys sold while a rung stood can go to other rungs, or entirely to the treasury, depending on transaction order | QuantumBoys.sol | `pocs/canary-share-split-at-funding-time.t.sol` |
| 28 | low | proven | The canary allows rungs with a zero share, but Boys treats the canary as closed only when all four bits are set, so the canary's share can be stuck in Boys indefinitely | QuantumBoysCanary.sol | `pocs/zero-share-rung-strands-canary-share.t.sol` |
| 29 | low | proven | 'State: Sealed', the colour and the crystal describe the current holder's wallet but are published as token traits. Anyone can switch them on cheaply, and a buyer who pays for a 'Sealed' Boy receives a Dormant one | QuantumBoysRenderer.sol | `pocs/sealed-state-trait-follows-holder.t.sol` |
| 30 | low | proven | 'Reveal in any later block' is unsafe if the commit isn't final: commits in the same block tie, and the first reveal (i.e. the block builder's) wins | QuantumBoysCanary.sol | `pocs/canary-commit-tie-reorg-front-run.t.sol` |
| 31 | low | proven | The rung-4 address is an ordinary account whose private key the first rung-4 reveal publishes. Anything sent there can be swept by anyone, and the deploy log invites mistakes | QuantumBoysCanary.sol | `pocs/rung4-address-sweepable.t.sol` |
| 32 | low | proven | execute signs no gas amount, so a relayer can starve a heavy inner call behind a target that swallows failures and still collect the fee | Seal.sol | `pocs/execute-signs-no-gas-limit.t.sol` |
| 33 | low | proven | No test catches removing newKeyHash from recoveryDigest, a change that would let a front-runner take over any Seal during recovery | Seal.sol | `pocs/recovery-digest-newkey-unpinned.t.sol` |
| 34 | low | proven | No test catches removing key from the canary commitment, a change that would let a key-less pre-commit steal any bounty | QuantumBoysCanary.sol | `pocs/canary-commitment-key-unpinned.t.sol` |
| 35 | low | proven | No test exercises the fail-closed catch in VerifierRegistry._call; a fail-open change would accept any malformed signature | VerifierRegistry.sol | `pocs/registry-catch-failopen-unpinned.t.sol` |
| 36 | low | proven | No test catches moving the nonce increment after the calls, a change that would allow re-entrant replay of one signed batch | Seal.sol | `pocs/execute-nonce-ordering-unpinned.t.sol` |
| 37 | low | proven | test_constructor_rejectsBadVerifiers and test_constructor_rejectsDuplicatesAndMismatch stop after their first case and still pass | VerifierRegistry.t.sol | `pocs/vacuous-registry-constructor-tests.t.sol` |
| 38 | low | proven | Nine security checks are caught only by the audit/ invariant harness, which forge test does not run | QuantumBoysInvariants.t.sol | `pocs/invariant-only-guards.t.sol` |
| 39 | low | proven | Recovery and timelock windows run on wall-clock time and recovery requests have no deadline, so a rollback fork can erase the owner's cancel while the thief's recovery keeps its readyAt | Seal.sol | `pocs/rollback-erases-recovery-cancel.t.sol` |
| 40 | low | valid-design | Cancelling a thief's recovery needs a fresh Falcon signature from the owner within 7 days. A cancel pre-signed for a watchtower dies at the owner's next execute | Seal.sol | — |
| 41 | low | valid-design | The default flow (mint to my wallet, then transfer into the Seal) leaves each Boy under an exposed ECDSA key, yet README step 3 says sealing needs 'no signature' | README.md | — |
| 42 | info | proven | 'The backup must be a different family' is enforced only as alg != 1. ML-DSA-87 is lattice-based like Falcon, any Falcon verifier registered under a new id is accepted, and the same key can be both main and backup | SealFactory.sol | `pocs/backup-family-enforced-only-by-alg-id.t.sol` |
| 43 | info | proven | registry.verify() is documented to never revert, but it does when a verifier returns empty, short or non-0/1 data, or when the verifier address has no code | VerifierRegistry.sol | `pocs/registry-verify-can-revert.t.sol` |
| 44 | info | proven | 'Up to 10 per transaction' is really 10 per call: one contract can buy the whole sale in one or two transactions | QuantumBoys.sol | `pocs/mint-cap-is-per-call.t.sol` |
| 45 | info | proven | No test catches removing keyHash from the factory _salt, a change that would let an attacker's key take over a victim's predicted Seal address | SealFactory.sol | `pocs/seal-salt-keyhash-unpinned.t.sol` |
| 46 | info | proven | No test catches removing deadline from executeDigest, a change that would let a relayer run a signed action at any later time | Seal.sol | `pocs/execute-deadline-unpinned.t.sol` |
| 47 | info | valid-design | Rotating the Falcon key or finishing a recovery kills ERC-1271 signatures, but Seaport orders already validated on-chain (and all approvals) stay live | Seal.sol | — |
| 48 | info | valid-design | The immutable treasury can be any address, and anyone can trigger withdraw. If it's an ECDSA wallet, the same quantum capability that breaks the canary takes all sale money, and it can never be re-pointed | QuantumBoys.sol | — |
| 49 | info | valid-design | Several spec safeguards are missing and not listed as dropped: unseal delay, checkpoint registry and emergency freeze, relayer gas pool, PQ threshold governor, locked() and an approval policy. Seal NatSpec also overstates protection of other assets | README.md | — |
| 50 | info | not-an-issue | The spec's cancellable 7-day unseal delay is missing: one leaked or phished Falcon signature empties the Seal in a single transaction and can also disable the backup key | Seal.sol | — |
| 51 | info | not-an-issue | No unit test checks that re-proposing a verifier restarts the 30-day clock | VerifierRegistry.sol | — |
| 52 | info | not-an-issue | No test covers chainid and address(this) in the 1271, recovery, possession and create digests | Seal.sol | — |
| 53 | info | not-an-issue | No test checks that a contest replacement updates claimBlock, so a later committer could take the bounty | QuantumBoysCanary.sol | — |
| 54 | info | not-an-issue | mint(to, quantity) plus the 'mint straight into your Seal' UX lets a hijacked or cloned mint page send a victim's paid Boys to the attacker's real Seal, through the genuine contract | QuantumBoys.sol | — |
| 55 | info | not-an-issue | Seals can never send their own transactions (no ERC-4337/EIP-7701), lack common receiver hooks, and can't be upgraded; after an ECDSA cut-over or late in the quantum era every Seal action, including time-critical cancels, depends on an ECDSA-signed submitter | Seal.sol | — |
| 56 | info | refuted | A single backup-scheme verification in startRecovery may not fit under the 16,777,216-gas per-transaction cap (EIP-7825), which would silently make every backup on that algorithm useless | Seal.sol | — |
| 57 | info | refuted | A precompile-style adapter that burns all forwarded gas on an invalid signature can never pass the KAT within 2^24, and it lets anyone grief ERC-1271 callers' gas | VerifierRegistry.sol | — |
| 58 | info | refuted | The EIP-8052 precompile swap is locked to the exact Falcon encoding chosen at deploy: the KAT can never be replaced and Seals hard-code alg 1 | VerifierRegistry.sol | — |
| 59 | info | refuted | Every Seal's main key is fixed to alg id 1, so holders can't move to Falcon-1024 or ML-DSA without unsealing to ECDSA | Seal.sol | — |

## Raised by the council (proofs in `council-cipher.t.sol` and `council-skeptic-governor-propose-gas-cliff.t.sol` where noted above)
| Severity | Raised by | Finding |
| --- | --- | --- |
| medium | Cipher | The KAT never changes the public key: a verifier that ignores `publicKey` passes at launch, at propose and at activate, and makes every Seal forgeable |
| medium | Cipher | The 'different-family' backup is never load-bearing: a Falcon forger overrides the SLH-DSA key instantly, and there is no algorithm-break mode |
| low | Cipher | The KAT's negative probes are random points: they can't see the norm-bound window, so a norm check over s1 only (a universal forgery) passes |
| low | Cipher | The governor Seal inherits the 7-day backup recovery: one stolen SLH-DSA backup key captures governance in 7 days (less than the 30-day timelock it fronts), and every sealed Boy by day 37 |
| info | Cipher | The SLH-DSA parameter set isn't pinned, and only SLH-DSA-SHA2-128s is feasible on the EVM, but nothing on-chain can tell it apart from the other 128-bit sets |
| info | Cipher | Round-3 Falcon signatures are not key-binding. The proof of possession is sound only because possessionDigest hashes the key, and the mock models a key-binding scheme, so the tests can't see Falcon-specific regressions |
| medium | Skeptic | Governor can't propose a same-cost verifier fix above ~4.9M gas per Falcon verify (2^24 tx cap), so a buggy software verifier becomes unpatchable |
| low | Skeptic | The renderer's immutable on-chain description states the security promise that the code breaks |
| medium | Prover | Pinning the verifier's codehash does not pin its behaviour: storage-flag, time-bomb and external-dependency verifiers pass the KAT and the timelock, then accept forgeries |
| medium | Prover | Governance can be captured with only the governor Seal's backup key (7 days), then every sealed Boy (day 37) |
| low | Prover | cancelRecovery does not stop a backup-key thief, and finishRecovery keeps the now-public backup key |
| info | Prover | Transaction-scoped approval fix: residual for-all reuse in the same transaction (implementation note for the top fix) |

## Raised but not proof-checked
These were over the proof cap (16) or info-level (15). Quick triage: the medium ones are covered by the priorities above. The Safe-of-Seals governor problem feeds into #2, renderer immutability into #10, the legal takedown point into #10, and the forge gas multiplier into #3. Most of the low ones are test gaps (#11) or documentation.
| Severity | Finding | File |
| --- | --- | --- |
| medium | A Safe-of-Seals PQ-threshold governor is not a drop-in: Safe 1.3/1.4.1 needs legacy ERC-1271, which Seal lacks, and each Seal owner adds a Falcon verify under the 2^24 cap | Seal.sol |
| medium | 'Nobody can change the art later' holds only if the final renderer and its data pointers are immutable; QuantumBoys accepts any renderer address | QuantumBoys.sol |
| medium | The immutable renderer cannot be changed even for a legal takedown, and the project's reference images are third-party copyrighted works | README.md |
| medium | forge's default 1.3x gas estimate pushes the registry deploy over EIP-7825's 2^24 cap at lower verify costs than the cap alone implies, and the failing tx leaves a half-deployed system with shifted nonces | VerifierRegistry.sol |
| low | Each negative known-answer sub-check and the activation re-check can be deleted without any test failing | VerifierRegistry.sol |
| low | No test checks tokenURI's sealed flag against non-Seal contracts, so a fake Seal could get 'SEALED' art | QuantumBoys.sol |
| low | No test covers the finishRecovery timing boundary or its possession check | Seal.sol |
| low | No test covers the canary-closure condition, the fallenMask fallback or the treasury PayFailed check | QuantumBoys.sol |
| low | Several tests pass for the wrong reason or assert nothing | VerifierRegistry.t.sol |
| low | Executed records nothing about the calls: ETH leaving a Seal and calls to contracts without events leave no log, and ERC-1271 signatures leave no trace until used | Seal.sol |
| low | rotateKey and setBackup clear a pending recovery without RecoveryCancelled, and startRecovery can re-run while one is pending (new key, reset clock), so event-built watchtower state goes wrong | Seal.sol |
| low | The art changes on rotateKey, finishRecovery and a canary rung falling with no MetadataUpdate, so marketplaces show stale crystals and canary state | QuantumBoys.sol |
| low | Signed executes are bearer instruments with no deadline cap: whoever holds one can sit on nonce n, block everything signed after it, and choose which same-nonce message lands | Seal.sol |
| low | isSealed() is an instantaneous owner-type check: a Boy can be sealed and unsealed inside one transaction to collect 'sealed holder' perks | QuantumBoys.sol |
| low | Seal clones cannot receive ETH sent with a 2300-gas stipend (.transfer/.send) in third-party transactions | SealFactory.sol |
| low | The audited build cannot be reproduced byte-for-byte: evm_version unpinned, auto-detected remappings in metadata, no VCS, untagged forge-std | foundry.toml |
| info | README step 5 overstates marketplace support: every fill makes the buyer pay for a full Falcon verify, sweeps hit the per-transaction gas cap, Blur cannot take Seal orders, and OpenSea support is unconfirmed | README.md |
| info | The same Seal ERC-1271 signature has many valid byte forms (abi.decode accepts extra bytes, and Falcon signatures are randomized) | Seal.sol |
| info | Requirements the ZKNox ETHFALCON adapter (and the backup adapters) must meet for the security claims to hold | IPQVerifier.sol |
| info | The handoff spec says canary claims sign the claimant's address and can't be front-run. The code instead publishes the key and relies on a 7-day contest | QuantumBoysCanary.sol |
| info | The renderer can never be changed after deploy, but the only metadata test checks the data-URI prefix | QuantumBoys.t.sol |
| info | If the wallet app derives the Falcon or backup keys from an ECDSA wallet signature, a quantum attacker can recreate them | README.md |
| info | Deploy-script must-dos: nothing on-chain enforces these, and with no owner a mistake can't be fixed | README.md |
| info | The README's gas figures leave out the 21k base cost, calldata and realistic key sizes ('about 71k gas' to seal is really about 92-99k) | README.md |
| info | mint uses _mint with no receiver check, so Boys can be minted into contracts that can never move them (QuantumBoys itself, the canary, the factory, the Seal implementation) | QuantumBoys.sol |
| info | Minor guards that can be removed with no test failing | Seal.sol |
| info | Mutation campaign: 179 mutants; 114 killed by forge test, 9 only by the out-of-tree invariants, 49 survive both (7 equivalent) | Seal.sol |
| info | Requirements for the post-quantum wallet and signing client (the on-chain design assumes them, and nothing specifies them yet) | Seal.sol |
| info | Operational must-do list: watchtower event specification, services, alerting, private orderflow and front-end hardening | README.md |
| info | Q-day runbook: what holders and the team must have done before the event | README.md |
| info | Deliverables: renderer acceptance harness and deploy script (dry run and anvil broadcast pass); what the script cannot assert on-chain | DeployQuantumBoys.s.sol |
