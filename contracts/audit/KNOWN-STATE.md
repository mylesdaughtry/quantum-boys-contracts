# Quantum Boys: known state (the baseline an audit is compared against)

What is decided on purpose and what is already known and accepted, so a review can tell a new
problem from a design choice. Only the baseline classifier of an audit run reads this file; the
specialists stay blind to it. A row here closes a finding only when it describes the finding's
concrete attack (same actor, same steps, same mechanism). Overlap in topic is not a match.

Sources: the owner's decisions (dated), `FINDINGS.md` (status tables), `../README.md`.

## Design invariants (decided; a deviation from one of these IS a finding)

| # | Invariant | Where |
| --- | --- | --- |
| D1 | A Boy in a Seal moves only by that Seal's own signed action. Approvals given by a Seal are transient, tagged with the Seal's nonce, and honoured only while that Seal is executing; approvals given before sealing don't carry in. An action can't start another action of the same Seal from inside it (`Busy`). | `QuantumBoys._isAuthorized`, `Seal._run`; FINDINGS 1, R3; run 2 QB-15 |
| D2 | The box: an action signed by the main key alone is an order that waits 3 days before anyone can run it. The main key can tear an order up. The backup key's lockdown kills waiting orders and shuts the main key out; it sounds once and holds until a recovery or both keys lift it (a repeat is refused, so a stolen backup key can't void the owner's both-keys answer). Both keys together act at once. ERC-1271 needs both keys. | `Seal.sol`; owner "Yes, build the box" 2026-12-05; run 2 QB-6 |
| D3 | Nobody has power over anyone's Seal. No owner, no council, no pause, no upgrade. Each Seal pins its own verifiers and changes them only by its own signature. Anyone may list a verifier (30-day wait); listing moves nobody; new Seals start on launch verifiers only. | `VerifierRegistry`, `SealFactory`; owner 2026-12-05 |
| D4 | A verifier is frozen only by proof: a forgery on one of that algorithm's canary keys (commit, then reveal), which also pays that verifier's bounty. A freeze stops main-key-only actions on it and kills pending recoveries it approved. | `VerifierRegistry` |
| D5 | Every signed message binds chain, Seal, purpose, nonce and key epoch. | `Seal.sol` digests; FINDINGS 6 |
| D6 | Sale money goes only to the treasury, which must be a factory Seal (constructor). Listing proceeds go only to the seller: `buy` pays the seller (or sets the price aside for them) before any code of the buyer's runs, and `mint`, `buy`, `withdraw`, `claimProceeds` share one transient lock. The deployer gets nothing and can do nothing after the launch. | `QuantumBoys.withdraw`, `buy`, `claimProceeds`; run 2 QB-5 |
| D7 | 512 Boys, 0.015 ETH each, 10 per wallet (the transaction sender, or a Seal minting as its own signed action). | `QuantumBoys.mint`; R4 |
| D8 | The art is fixed at launch: one file, stored in data contracts that can't be called, checked by the renderer's constructor against its hash. Nothing can change it. The 512 combinations are all different and public before the sale; the reveal only shifts which Boy gets which (`(id - 1 + offset) % 512`). | `QuantumBoysRenderer`, `ArtData` |
| D9 | The renderer adds nothing to the owner's art. Dormant (not in a trusted Seal): grey picture plus an `animation_url` page (no script) showing colour on hover or tap. Sealed: the art in colour. The hover page starts with a Content-Security-Policy that forbids script, outside loads and forms. | owner 2026-12-06 |
| D11 | A drawing in the art file holds only what is on the art builder's lists: named SVG drawing elements, named settings, listed CSS functions, simple CSS selectors kept under the layer's own class, links only to things inside the file or embedded pictures, no animation. `build_art.py --check` applies the lists to any finished art file and accepts a layer's CSS only in the exact form the builder writes (no comments, nothing it would read differently from a browser). No layer may be named "State" or "Revealed", and no two layers share a name (checked by the builder, `--check` and the renderer's constructor). | `art/build_art.py`, `QuantumBoysRenderer`; FUSED-AUDIT QB-1 to QB-4 (2026-12-06), run 2 QB-8 and R-1 (2026-12-07) |
| D12 | A listing made before the reveal ends when the reveal is scheduled; nothing can be listed between scheduling and the reveal. | `QuantumBoys.list`, `buy`; run 2 QB-17 |
| D13 | A canary proof is revealed at least `PROOF_DELAY` (32) blocks after its commitment. | `VerifierRegistry.prove`; run 2 QB-14 |
| D10 | Verifiers are pure: exact lengths, one encoding per key and signature, clean false on malformed input, no storage, environment or call opcodes beyond the SHA-256 precompile. | FINDINGS 5 |

## Accepted residuals (known, decided, not to be re-reported unless the reasoning is broken)

| # | Residual | Why accepted | What would reopen it |
| --- | --- | --- | --- |
| A1 | With one key each, the backup key wins: a thief holding only the backup key takes a Seal after the 7-day recovery if the owner has only the main key and does nothing. | Owner "Keep as built" 2026-12-05. The alternative (main key cancels during lockdown) is a stalemate that strands Boys. The main key's stop button and pre-signed cancel file work only while the Seal is not locked down, and a thief locks it down first; the owner's real answer is both keys (replace the backup key). | A way to finish a recovery faster than 7 days, or without the owner being able to see or stop it with both keys. (Run 2 QB-6 was such a way: the repeatable alarm. Fixed.) |
| A2 | A secret break of a verifier is not frozen until someone reproduces it on a canary key. | The cost of having no council (owner 2026-12-05). The backup key on a different algorithm and `executeWithBoth` are the escape. | A break that can't be shown on a canary key but works on holders' keys. |
| A3 | Verifier bounties launch with 0 ETH. | Owner "Leave them empty" 2026-12-06. Anyone can fund them later; ETH added can't be withdrawn. | (a choice, not a risk claim) |
| A4 | 'State: Sealed' and the colour describe where the Boy is now, not a permanent trait. Anyone can make a Seal and seal a Boy; a Boy sold out of a Seal arrives dormant. | By design; the metadata description says so. FINDINGS row 29. | A way to show Sealed for a Boy that is not in a trusted Seal. |
| A5 | Boys sent to a Seal address before that Seal is created are stuck if its keys are lost. No `Sealed` event for counterfactual Seals. | Documented; the wallet won't send a Boy to an uncreated Seal. FINDINGS 8. | A way for someone else to create or claim that Seal. |
| A6 | A sealed Boy can't be listed on OpenSea; accepting an OpenSea offer needs both keys and the Boy arrives unsealed. Built-in listings don't show on OpenSea. | Decided: Boys stay sealed when sold. | |
| A7 | The reveal uses a future block hash. The proposer of that block can bias it. | Usual for block-hash reveals; value at stake is the rarity of 512 pictures, each Boy equally likely beforehand. If nobody reveals within 256 blocks it is scheduled again. | A cheaper way to choose the outcome than proposing the reveal block, or a way for a non-proposer to re-roll. |
| A8 | ZKNox's Falcon core and SKALE's SLH-DSA library are unaudited by their authors' own account. | For the external audit. NIST vectors and OpenSSL signatures pass; a canary freeze is the on-chain backstop. | |
| A9 | The wallet's `@noble/post-quantum` is not independently audited; its Falcon signing makes no side-channel claim; the browser is in the trust path. | Documented in `../../wallet/README.md`; the treasury signs with `cli.js` offline. | |
| A10 | `isValidSignature` reverts on a malformed signature instead of returning `0xffffffff`. | Minor, left as is (v2 review). | |
| A11 | The deploy script's code comparison refuses a correct launch after a partial rebuild ("code differs from this build"). | Fails safe; the launch steps start with `forge build --force`. FINDINGS "Layered art". | A way for it to ACCEPT code that is not this build. |
| A12 | The hover/tap page is tested as markup only, not on real phones or on OpenSea. | Open item for the test-network rehearsal. | |
| A13 | The art in `art/build` is a stand-in until the owner's files arrive. The deploy script refuses it on mainnet, also with its stand-in flag cleared (it knows the stand-in's hash without the flag; run 2 H-16). | A rebuilt stand-in with different bytes (another machine's PNG compression, a changed builder) is caught only by its flag. | A way to launch on mainnet with the stand-in flag set, or to clear the flag on the shipped stand-in without changing the art. |
| A14 | Nothing in the repository watches a Seal or alerts a holder. The wallet only makes the pre-signed alarm and cancel files. A watchtower can stop a main-key thief by itself; against a backup-key thief (who locks down first) it can only tell the holder. | Known from the Monte Carlo (`montecarlo/RESULTS.md` section 4). A product gap, not yet decided by the owner. | |
| A15 | Rarity weights are honoured only approximately: the 512 Boys are picked at random by weight and must all differ, so a piece's count varies from build to build and rules shift it. `rarity.txt` shows the real counts. | Known from the Monte Carlo (section 3). Not yet decided by the owner whether exact counts are wanted. | |
| A16 | The art builder's lists are deliberately narrow: art using an element, setting or CSS feature not on them is refused with a message, not built. | The price of D11. | A way to get something active or external THROUGH the lists. |
| A17 | A thief with only the main key can void one both-keys action by queueing an order first (one nonce for both). | The owner sounds the alarm first; during a lockdown the main key can't queue. Known since run 2 (H-8); a separate nonce would change every digest. Not yet decided by the owner. | A way to void both-keys actions during a lockdown. |
| A18 | A lockdown never expires on its own; an alarm sent after the backup key is lost freezes the Seal until both keys (or a recovery the lost backup can't sign) lift it. | Run 2 H-12. A pre-signed alarm file should be kept like the backup key. Not yet decided by the owner. | |
| A19 | Two people holding the same backup key (owner without the main key, and a thief) can restart each other's recovery for ever. | Inherent: the contract can't tell them apart. Both keys end it. Run 2 critic C6. | |
| A20 | The 10-per-wallet cap counts the transaction's sender (D7): a contract a buyer calls during the sale can use up that buyer's 10, and smart-account users behind one bundler share 10. | D7 as decided; run 2 H-1 (a) and (b). | |
| A21 | Whoever builds the reveal block (not only its proposer) can choose its hash. | Run 2 QB-16. The owner kept the block-hash reveal (2026-12-07) and it is written in the README as a known limit. The reveal block is 70 blocks after scheduling (`REVEAL_DELAY`, was 5), past the 64 slots of proposers named in advance, so whoever schedules it can't also pick who builds it. Listings can no longer be sniped at the reveal (D12). | A way to choose the outcome without building the reveal block, or for whoever schedules the reveal to pick who builds it. |

## Proven true (don't re-derive)

- EIP-7702 accounts and contracts can't be Seal keys' verifiers by accident: verifier code hashes are pinned. FINDINGS 2.
- Every launch step fits Ethereum's 2^24 gas cap per transaction with the real verifiers. FINDINGS 3.
- `executeWithBoth` ignores the registry only when the two keys use different algorithms. R1.
- A Seal's listing dies when the Seal changes a key or locks down, and can't be bought while its verifier is frozen.
- The deploy script makes 59 checks. 57 were removed in turn, and each time a test failed. 17 of those always hold with this code, so their tests fake a bad answer. The other 2 check the script's own arithmetic (Falcon key conversion; the planned address, right after the nonce check) and no test can trip them.
- A million random actions (`test/invariants/MonteCarlo.t.sol`, stand-in verifiers): no sealed Boy moved without its Seal's action, no order ran early, in a lockdown or after an alarm, sale money exact. It does not cover recovery, freezing, the reveal or the real verifiers.
- The reveal's shift is uniform over 512 (200,000 trials, cross-checked against the contract).
- A script planted in the hover page runs without the Content-Security-Policy line and does not run with it (checked in a Chromium browser).

## Trust assumptions the code does not enforce (say so if a finding depends on one)

- The owner's layer files are the owner's: the art builder cleans them, but the deployer chooses which art file to launch with. The treasury's signature covers the treasury Seal's creation, not the art.
- The repository deployed from is the audited one (the script compares deployed code with the local build, nothing more).
- Who holds the treasury keys, and that the backup key is kept apart from the main key.
