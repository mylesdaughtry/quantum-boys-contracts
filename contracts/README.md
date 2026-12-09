# Quantum Boys: v2 contracts (audit fixes applied, ready for your edits, then the audit)

512 Boys, free to mint. A Boy is **sealed** while it sits in a **Seal**: a wallet that only acts
on a post-quantum signature checked on Ethereum. Sealed Boys show their colour; unsealed Boys stay
grey ("dormant").

v2 applies the fixes from the 86-agent review (`audit/FINDINGS.md`) with the four choices made on
2026-12-04:
1. **Selling:** Boys stay sealed when sold. Accept an offer inside one signed action, or list at a
   fixed price in the Boys contract.
2. **Upgrades:** each holder opts in to a new verifier for their own Seal. Anyone can list one
   (30-day wait). There is **no council** (decided 2026-12-05): a verifier is frozen only by a
   canary proof, which anyone can make (see step 8). Nothing can move or take anything.
3. **Verifier at launch:** ZKNox's main Falcon code (easier to audit). Holders can opt in to a
   cheaper one later.
4. **Fair mint:** traits hidden until after the sale; free to mint (gas only), in three phases from the mint start: the first hour only wallets on an allowlist (a Merkle root fixed at deploy, `allowlistMint`) mint, 1 each; the second hour, still allowlist only, up to 2 each in all (a wallet that missed the first hour mints both then); then the public sale, open to everyone, up to 6 per wallet over the whole sale (decided 2026-12-08 and 2026-12-09).
5. **Art** (decided 2026-12-06): the user's own art, as layers that combine, stored on Ethereum.
   Dormant Boys are grey; hover or tap for the colours. Until the art arrives, stand-in layers are
   used, and the deploy script refuses them on mainnet. See `../art/README.md`.
6. **The collection's fee** (decided 2026-12-07): 10% of every sale in the built-in market goes to
   a fee splitter that pays half to the treasury and half to the artist's Seal. Other
   marketplaces are asked for the same 10% (EIP-2981, `royaltyInfo`); paying it is up to them, and
   nothing can make a private sale pay it. The treasury uses its half to buy Boys with its own
   keys (by hand, not by the contract: a contract that buys on its own can be gamed).

**No canary ladder** (decided 2026-12-06): the sale no longer funds the canary ladder in
`../canary` (its own project), and the launch no longer deploys it. The mint is free, so
there is no sale money. The registry's *canary keys* (step 8 below) are a different thing and stay: they are
how anyone proves a verifier broken.

## Files

| File | What it does |
| --- | --- |
| `src/QuantumBoys.sol` | The NFT. Mint, reveal, money split, built-in listings with the 10% fee, the royalty other markets are asked for, "is it sealed?", metadata. No owner. |
| `src/RoyaltySplitter.sol` | Takes the fee (and any royalty other markets pay) and pays it out, half to the treasury, half to the artist's Seal. Anyone can trigger a payout; nobody can send the money anywhere else. QuantumBoys makes it. |
| `src/QuantumBoysRenderer.sol` | Draws each Boy from the art layers stored on Ethereum (`../art/build/art.bin`, in data contracts): grey when dormant, with a hover page; in colour when sealed; nothing added to the art. |
| `script/ArtData.sol` | Splits the art file into data contracts (code = STOP, then up to 24,575 bytes). |
| `src/seal/Seal.sol` | The post-quantum wallet. Main key (Falcon) for daily use, backup key (SLH-DSA) for recovery. Main-key orders wait in "the box" for the wait the holder chose (3 to 30 days); both keys act at once. |
| `src/seal/SealFactory.sol` | Creates Seals (both keys must sign) and keeps the list of real ones. |
| `src/seal/VerifierRegistry.sol` | Which verifiers are trusted right now. Moves nobody, has no owner and no council. Anyone lists a verifier (30-day wait); anyone who proves one broken with a canary key freezes it and collects its bounty. |
| `src/seal/PQVerify.sol` | How every signature is checked: domain prefix, fail closed. |
| `src/verifiers/FalconVerifier.sol` | Falcon-512 adapter over ZKNox ETHFALCON (`../vendor/ETHFALCON`, MIT). |
| `src/verifiers/SlhDsaVerifier.sol` | SLH-DSA-SHA2-128s adapter (the backup key) over SKALE's `slhdsa-solidity` (`../vendor/slhdsa-solidity`, MIT). |
| `script/DeployQuantumBoys.s.sol` | The launch: plan, the treasury signs, run, re-check. Checks everything before it sends anything (see Deploy). |
| `script/rehearse-local.sh` | The whole launch rehearsed on a throwaway local chain, then a trial sale. |
| `../art/` | The art: your layer files go in `layers/`; `build_art.py` packs them into `build/art.bin`. See `../art/README.md`. |
| `../wallet/` | The holder's Seal Wallet (a web page) and the key tool the treasury signs with (`cli.js`). See `../wallet/README.md`. |
| `test/` | 239 tests: NIST vectors for both verifiers, real SLH-DSA keys made by OpenSSL used end to end, the independent v2 review's attacks (`ReviewV2.t.sol`), what happens when a verifier is broken (`BrokenVerifier.t.sol`), the box (`Box.t.sol`), the canary registry (`Registry.t.sol`), the deploy script (`Deploy.t.sol`), the fee and its payout (`Fee.t.sol`), the art and renderer (`Renderer.t.sol`, and `ArtBuild.t.sol` for whatever is in `../art/build`), an invariant suite, and a Monte Carlo over random lives of the whole system (`test/invariants/MonteCarlo.t.sol`; results in `audit/montecarlo/RESULTS.md`). |
| `audit/` | The reviews: findings, proofs, the v1 draft they target, the v2 review's proofs (`v2-review/`), the Falcon benchmark, the SLH-DSA fixture builder. |

## How it works

1. **Mint.** `mint(to, quantity)` from `mintStart` to `mintEnd`. Each wallet (the account sending
   the transaction) mints at most 10 over the whole sale; a Seal minting as one of its own signed
   actions counts as its own wallet, so Seals served by one relayer don't share a cap. You can mint
   straight into a Seal.
   Every Boy shows the same unrevealed picture. The art's 512 combinations are fixed and public
   from the deploy (`../art/build/art.json`); which Boy gets which is not.
2. **Reveal.** When the sale is sold out or over, anyone calls `startReveal()`, which names a block
   70 blocks ahead (about 14 minutes); after that block, anyone calls `reveal()`. That block's hash,
   which nobody knew at mint time, decides which Boy gets which combination: Boy `id` gets
   combination `(id - 1 + offset) mod 512`, the offset coming from the hash, so no two Boys share one.
   Someone must call `reveal()` within 256 blocks (about 50 minutes) of that block, or it has to be
   scheduled again, so run a bot.
   **Known limit (audit run 2, QB-16; the owner chose to keep it):** whoever builds the reveal
   block can try many versions of it and publish the one that gives the rarest art to a Boy they
   hold. That costs them about one block's value and takes no ETH and no Boy from anyone; it only
   decides rarity. The 70-block wait is past the 64 slots whose proposers Ethereum names in
   advance, so whoever calls `startReveal()` can't also pick who builds that block. Stronger
   options (Ethereum's own randomness, an outside randomness service, a secret committed before
   the sale) were weighed and not taken: more code to audit, an outside company, or a role for
   the team.
   A listing made before the reveal was priced blind, so it ends the moment the reveal is
   scheduled, before anyone can work out which art each Boy gets; nothing can be listed between
   scheduling and the reveal. List again afterwards. The seller says which they priced for
   (`list`'s `blind`: true before the reveal, false after), and the listing is refused if that no
   longer holds when it is made. A Seal's listing waits in the box for days, so without this a
   listing signed blind could go up after the reveal at its blind price, for anyone who has seen
   the art to buy (audit run 3, QB-22). Such an order now never runs; sign it again.
3. **Make a Seal.** The holder's wallet app makes a Falcon key and an SLH-DSA backup key. **Both**
   sign `createDigest`, then anyone submits `SealFactory.createSeal`. A typo in either key can't
   produce a Seal nobody can use. The address is known in advance (`sealAddress`), but **create the
   Seal before sending anything to it**. New Seals start on the launch verifiers (anyone can list
   a verifier, so a listing alone reaches nobody). A launch verifier proved broken since still
   counts, so a later freeze can't lock Boys already sent to a Seal's address.
4. **Seal a Boy.** Transfer it into the Seal (an ordinary transfer from your current wallet).
5. **Use a sealed Boy: the box.** An action signed by the main key alone is an *order*. Anyone
   submits it with `queue`; it waits the Seal's own wait (`orderDelay`), then anyone calls `run`.
   **The holder picks the wait** when the Seal is made: anything from **3 to 30 days**; the wallet
   suggests 7 (the owner's decision, 2026-12-07). Both keys sign it with the rest of the creation
   message; it isn't part of the Seal's address. It changes only by a signed action
   (`setOrderDelay`): with both keys at once, or by a main-key order that itself waits the current
   wait, so a thief can't shorten it quietly; orders already waiting keep their time. Both
   keys together act at once (`executeWithBoth`). The signer sets a deadline (it must fall after
   the wait), a relayer fee, optionally which relayer may queue it, and a gas floor (each call starts with at least that
   much gas; outside audit 1, OA-2). The fee is
   paid to whoever queued the order, and only when it runs. While an order waits:
   - the main key can tear it up (`cancelOrder`), to undo a mistake;
   - the backup key can sound the alarm (`lockdown`): every waiting order, every listing and every
     outstanding signature dies, and the main key can do nothing (not even cancel a recovery)
     until a recovery replaces it, or both keys lift the lockdown (`endLockdown`) or replace
     either key (a new key never sounded that alarm; outside audit 1, OA-3). It sounds once
     and holds; sounding it again is refused until it is lifted. It also cancels any recovery
     requested before it, which could name a key the thief holds (outside audit 2, OA2-2);
   - if someone proves the main key's verifier broken (step 8), nothing waiting can ever run ("jail").

   So a thief with only the main key gets nothing for the whole wait (3 to 30 days), in public, and the owner's backup
   key beats them. If the thief has a *copy* of the main key and the owner still has both keys,
   the owner wins at once: one both-keys action swaps the main key, which kills every waiting
   order. **Who wins a disagreement:** both keys beat one key; with one key each, the backup key
   wins (alarm, then a recovery the main key can't cancel), after 7 days. (The alarm sounds only
   once so that a stolen backup key can't keep moving the epoch in front of the owner's both-keys
   answer: audit run 2, QB-6.) Both-keys actions count on their own (`bothNonce`), apart from the
   main key's orders (`nonce`), so the main key alone can't void one by queueing an order first,
   even when the backup key's verifier is frozen and no alarm can sound (outside audit 2, OA2-1).
   The two keys are always two different keys: the factory refuses one key for both, and so does
   every later key change, or one signature would count as both (outside audit 2, OA2-3).
   Both keys act at once only while both verifiers are trusted: once one is frozen, anyone can
   forge its half, and one stolen key would count as both (audit run 3, QB-24).

   ERC-1271 signatures (permits, off-chain orders) act at once, so they need **both** keys: with
   the main key alone they would be a way around the box.
6. **Sell a sealed Boy without unsealing:**
   - *Accept an offer:* one signed action does `setApprovalForAll(market, true)`, then calls the
     market's accept function. The approval lives in transient storage, tagged with the Seal's
     run counter, and only works during that one signed action, so it dies with the action, even
     if someone runs a second action of the same Seal in the same transaction. An action can't
     start another action of the same Seal from inside it (refused, `Busy`). With the main key
     alone the offer must still be open when the wait is over; with both keys it is accepted at once.
   - *Fixed-price listing:* a signed action calls `QuantumBoys.list(id, price, expiry)` (with the
     main key alone it goes live after the wait, so set the expiry past that). A buyer
     calls `buy(id, to)` with exactly that price; the Boy goes straight from the Seal to `to`. If
     `to` is the buyer's Seal it stays sealed. 10% of the price (`feeOf`) goes to the fee
     splitter; the seller is paid the rest (or, if paying fails, it is set aside for them) before
     any code of the buyer's runs.
   - Standing marketplace approvals (OpenSea/Blur listings) are not possible for sealed Boys. That
     is the point: those approvals are controlled by ECDSA keys. Other marketplaces are asked for
     the same 10% as a royalty (EIP-2981, to the fee splitter); paying it is up to them.
7. **Lost main key.** The backup key signs `startRecovery(newMain, newBackup)`. After 7 days anyone
   calls `finishRecovery` with the new key's proof of possession. The main key can cancel during
   the 7 days with a cancel signed in advance for a watchtower (`cancelRecoveryWithSignature`,
   instant) or through an order, unless the backup key has sounded the alarm. If the backup key
   itself is stolen and the owner still has both keys, one both-keys action cancels the request,
   lifts any lockdown and replaces the backup (`setBackup`); the thief can't void it by sounding
   the alarm again. If someone proves the backup key's
   verifier broken during the 7 days, every request it approved dies, with no action from the
   holders. The cost: an honest request pending at that moment dies too.
8. **A broken verifier: canaries, not people.** Each algorithm has *canary keys*: public keys
   made from a public phrase ("Quantum Boys Canary v1: ..."), so nobody holds their private keys
   and nobody ever can (`canaryKey(alg, index)`, any index; anyone can recompute them). An honest
   signer can never sign for one. Anyone who shows a signature that a verifier accepts under a
   canary key has proved that verifier broken: they commit to the proof, reveal it at least 32
   blocks (about 6 minutes) later (`commit`, `prove`; copying a revealed proof means keeping the
   honest reveal out of 32 blocks in a row), the verifier is frozen for every Seal at once and for good, and they are
   owed that verifier's bounty (`fund(verifier)` adds to it; `claim` pays it). Each verifier has
   its own bounty, so listing a fake verifier and "breaking" it pays nothing real.
   Seals on a frozen verifier stop working with the main key
   alone, and orders already waiting can't run (so a forger is stopped too). If it is the backup
   key's verifier, a lockdown stops counting. The holder gets out with the other key, the slow
   way: if the main key's verifier is frozen, the backup key's recovery onto any trusted verifier
   (7 days); if the backup key's is, a main-key order through the box that moves the backup key to
   a sound verifier (`setBackup`, after the Seal's wait). Both keys together (`executeWithBoth`,
   and ERC-1271) are refused while exactly one of the two verifiers is frozen: anyone can forge
   the frozen half, so the other key alone would count as both and skip the box and the alarm
   (audit run 3, QB-24; the owner chose this over keeping both keys instant, 2026-12-08). Only if
   both verifiers are frozen and the keys use different algorithms do both keys still act, since
   no slower way out is left then and refusing would trap everything in the Seal.

   **What a canary can't catch** (outside audit 1, OA-1; the owner kept the canary as it is,
   2026-12-07). A canary key is uniformly random and has never signed anything, so only a forgery
   made from nothing can be shown on one. A break that needs a real key or a real signature to
   start from (a message the verifier doesn't fully bind, secrets one real signature reveals
   being reused, recovering a Falcon key from its structure) works on holders' keys but freezes
   nothing. Against those, each holder's defence is their own Seal: a forged main-key order waits
   the holder's wait in public, and the backup key (the other algorithm) sounds the alarm. The
   extension will watch each Seal and sound the holder's pre-signed alarm for them. Not taken:
   "witness keys", real keys made in a ceremony whose private halves are destroyed, because
   whoever kept one could freeze a verifier at will and the owner had nobody to share them with.
9. **New verifiers** (a cheaper Falcon, an EIP-8052 precompile, or a non-Falcon algorithm after a
   Falcon break): anyone lists it, it waits 30 days (during which a canary proof kills it), then
   each holder may opt in with `setMain`. Nobody is moved. Only Falcon-512 and SLH-DSA-SHA2-128s
   have canary keys; a new algorithm (such as ML-DSA) would need a new registry.
10. **Personal watchtower (optional).** A holder can pre-sign an alarm with the backup key and hand
   it to anyone they choose (their own server, a friend, a service). It can only sound the alarm,
   never move anything, and it goes stale when the holder's keys change.

Every signed message names the chain, the Seal and its key epoch, and carries the prefix
`QuantumBoys/v2 signed digest:`, so nothing is replayable elsewhere and old signatures die when a
key changes.

## Money

The mint is free (`PRICE` is 0, kept so older callers still read it); a mint that sends ETH is
refused. The treasury's income is its half of the collection's fee, below.

- `withdraw()` can be called by anyone and pays only the treasury, which **must be a Seal**: the
  constructor refuses anything else. With a free mint it only sweeps ETH that reached the contract
  by mistake (never what sellers are owed).
- Listing sales pay the seller 90% at once. If the seller can't take ETH, it waits for them in
  `proceedsOf` and is never part of the treasury's share.
- The other 10% goes to the fee splitter (`royaltySplitter()`), with any royalty other markets
  pay. Anyone calls `split()` (or `splitToken(token)` for a royalty paid in WETH): half to the
  artist's Seal, the rest (half, plus an odd wei) to the treasury. The artist's Seal is the
  address that follows from the artist's two keys; it need not exist yet, and whatever arrives
  waits there until the artist makes it with those keys. Both addresses are fixed at launch.

## Gas

One signature check costs about **3.99M gas for Falcon** (`test/FalconVerifier.t.sol`, ZKNox main)
and about **2.04M for SLH-DSA** (`test/SlhDsaVerifier.t.sol`), on the 61-byte message a Seal signs.
The first column is measured with mock verifiers (`test/Gas.t.sol`); the SLH-DSA figures in the
second are measured with the real verifier and real OpenSSL signatures (`test/SlhDsaEndToEnd.t.sol`),
and the Falcon check is added on top.

| Step | Mock verifiers | Real verifiers |
| --- | --- | --- |
| Mint 1 / mint 10 | 136k / 377k | no signature |
| Seal a Boy (transfer in) | 80k | no signature |
| Create a Seal (Falcon + SLH-DSA) | 256k | about 6.3M |
| Queue a main-key order (the signature is checked here) | 107k | about 4.1M |
| Run it after the wait: move a Boy out / accept an offer / list | 115k / 124k / 121k | no signature |
| Move a Boy out with both keys, at once (`executeWithBoth`) | 131k | about 6.2M |
| Buy a listed Boy (the 10% fee included) | 113k | no signature |
| Sound the alarm (`lockdown`, SLH-DSA) | 58k | about 2.1M |
| Start recovery (SLH-DSA) | 143k | 2.31M |
| Finish recovery (new Falcon key; + new backup key) | 79k | about 4.1M; about 6.2M |
| Prove a verifier broken (`prove`: makes the canary key, one check) | | about 4.1M Falcon / 2.21M SLH-DSA |

A main-key action now takes two transactions (queue, then run), but only the first checks a
signature, so it costs about what one action cost before the box. Every step checks at most two
signatures, so the most expensive (about 6.3M) fits far under
Ethereum's 16,777,216-gas per-transaction cap. ZKNox's experimental Falcon verifier costs about
0.73M per check; holders can opt in to it (or to an EIP-8052 precompile) once it is listed and past its wait.

Contract sizes (runtime, bytes): QuantumBoys 11,490; RoyaltySplitter 1,280; Seal 13,298;
SealFactory 3,956; VerifierRegistry 3,774; FalconVerifier 7,691; SlhDsaVerifier 6,986; renderer
9,324. All are under the 24,576 limit. The largest deploy code is SealFactory's, 17,771 (it deploys
the Seal implementation; QuantumBoys's, which makes the splitter, is 14,556), under the 49,152
limit. The art itself is data, not code: each data contract
holds up to 24,575 bytes of it (the stand-in needs one).

## Still to do before launch

- **Done (2026-12-06): the holder's wallet** (`../wallet/`). A web page that makes both keys,
  creates the Seal, and drives every action above, plus a command-line key tool for the treasury.
  After the launch, fill in `../wallet/config.js` with the three addresses.
- **Your inputs:** the treasury's two keys (a Falcon-512 key and an SLH-DSA key, kept apart), the
  artist's two public keys (the artist makes their own pair with the key tool, not the
  treasury's; only the public halves go into the launch, and their half of the fee goes to the
  Seal those keys make, forever), the mint dates, and the final original art: layer files in `../art/layers/`, built with
  `python3 -I ../art/build_art.py` (see `../art/README.md`). The verifier bounties (paid to whoever proves a verifier
  broken) launch empty (your call, 2026-12-06); anyone, including the treasury Seal, can add to
  them later with `fund(verifier)`. ETH added can't be taken back.
- **A test-network rehearsal with the real treasury keys** (Sepolia, say), before mainnet, signed
  with the wallet's key tool (see Deploy, step 2).
- **The audit**, by your firm, including the deploy script, the wallet (`../wallet/`) and the four
  cryptography packages it uses.

## Deploy

`script/DeployQuantumBoys.s.sol` launches everything, in this order: Falcon verifier, SLH-DSA
verifier, registry (those two as its launch verifiers), Seal factory, treasury Seal, the art (one
data contract per 24,575 bytes of `../art/build/art.bin`), renderer, QuantumBoys (which makes the
fee splitter). The deployer gets no power over any of it; it only pays the gas: 7 transactions
plus one per art data contract (8 with the stand-in art), about 23M gas in all, measured in the
local rehearsal with the real verifiers and the stand-in art (about 0.023 ETH at a 1 gwei gas price;
scale by the price on the day). Your art adds about 216 gas a byte to store, plus about 53,000 per
data contract; `build_art.py` prints the estimate. Forge's estimate before it sends is higher
(about 30M with the stand-in), because it adds a margin; keep that much ETH in the deployer. The largest, creating
the treasury Seal, is about 6.5M. The verifier bounties launch empty.

The treasury Seal is created with a signature from each treasury key, over addresses that follow
from the deployer's nonce. So the launch has four steps. Files go in `deploy/<chain id>/`
(public keys and signatures only: they are not secret; the private keys never touch this folder).

First, the treasury's two keys, each made on its own offline machine with the wallet's key tool
(`../wallet/cli.js`; it asks for a password and writes the key file locked with it):
`node cli.js falcon-keygen --out <dir>` writes `falcon.pub` (copy it to
`deploy/1/treasury-falcon.pub`); `node cli.js slh-keygen --out <dir>` writes `slh.pub` (copy it
to `deploy/1/treasury-slh.pub`) and prints a backup code to write on paper. OpenSSL 3.5+ can make
the SLH-DSA key instead (below).

The artist makes their own two keys the same way, on their own machine, and sends you only the
two `.pub` files: copy them to `deploy/1/artist-falcon.pub` and `deploy/1/artist-slh.pub`. They
must not be the treasury's keys (the script refuses that). The artist signs nothing for the
launch; after it, they make their Seal from those keys in the wallet, at the address `plan()`
prints, and find their half of the fee there.

Before step 1, check the art file you are about to launch with, whoever built it:
`python3 -I ../art/build_art.py --check ../art/build/art.bin`. It reads every drawing in the file
and refuses anything but still SVG shapes and embedded pictures (the art can never be changed
after launch, and it is shown inside a web page: see `audit/FUSED-AUDIT-2026-12-06.md`, QB-1 to
QB-4). After the launch, the same check can be run on the bytes read back from the data contracts.

Also before step 1, and again if any file changes before step 4, rebuild everything from scratch:
`forge build --force`. The checks compare the deployed code with the build in `out/`, and a
partial rebuild can leave `out/` holding code compiled differently from what the script deploys
(the checks then refuse a correct launch with "code differs from this build").

1. **Plan** (sends nothing). Prints every address and `PLAN_NONCE`, and writes
   `deploy/1/sign-this.bin`, the 61 bytes both treasury keys sign, and `plan.json`. From here until
   step 3, send nothing else from the deployer: any transaction moves the addresses.
   ```bash
   EXPECTED_CHAIN_ID=1 TREASURY_FALCON_PK=deploy/1/treasury-falcon.pub TREASURY_SLH_PK=deploy/1/treasury-slh.pub ARTIST_FALCON_PK=deploy/1/artist-falcon.pub ARTIST_SLH_PK=deploy/1/artist-slh.pub forge script script/DeployQuantumBoys.s.sol:DeployQuantumBoys --sig "plan()" --rpc-url <rpc> --sender <deployer>
   ```
2. **Sign** `sign-this.bin` with both treasury keys, offline. Don't trust the planning machine for
   what you sign: the key tool rebuilds the launch message itself from values you check on your
   own (the chain id, the deployer's address and `PLAN_NONCE`, and the two treasury public keys),
   prints every address it implies, and signs only if `sign-this.bin` is exactly that message
   (audit run 2, QB-7: a swapped file could otherwise get both keys to sign a treasury takeover).
   With `LAUNCH` = `--chain 1 --deployer <address> --nonce <PLAN_NONCE> --falcon-pub deploy/1/treasury-falcon.pub --slh-pub deploy/1/treasury-slh.pub`:
   `node cli.js falcon-sign --key <dir>/falcon.key.json --in sign-this.bin --out treasury-falcon.sig LAUNCH`
   and `node cli.js slh-sign --key <dir>/slh.key.json --in sign-this.bin --out treasury-slh.sig LAUNCH`.
   Or:
   - SLH-DSA with OpenSSL 3.5+, which checks nothing, so first run
     `node cli.js check-launch LAUNCH --in deploy/1/sign-this.bin` and sign only if it says the file
     matches. The public key file is the raw 32 bytes:
     `openssl pkey -in treasury-slh.pem -pubout -outform DER | tail -c 32 > deploy/1/treasury-slh.pub`;
     the signature: `openssl pkeyutl -sign -rawin -inkey treasury-slh.pem -in deploy/1/sign-this.bin -out deploy/1/treasury-slh.sig`.
   - Falcon with any standard Falcon-512 (round 3) signer: the public key as its standard 897
     bytes, the signature detached (header byte 0x39, as PQClean and liboqs write it, padded or
     not). The script turns both into the form `FalconVerifier` takes.
3. **Run.** Everything is checked in a simulation first; forge sends only if every check passes.
   `--slow` stops at a failed transaction. On mainnet add `EXPECTED_ART_SHA256=<the "sha256" in
   art/build/art.json of the final build>`: only that art file goes up (audit run 3, QB-28: a
   stand-in rebuilt without its mark would pass every other check). If a run stops partway, look at
   the deployer's transactions before running again. The two verifiers are kept if they are this
   build. A registry or factory already at its planned address is kept only with
   `KEEP_EARLIER_CORE=true`, after you have checked it was your own earlier run: its code can be
   checked, its constructor can't (QB-27). The art, the renderer and QuantumBoys can't be resumed;
   if the deployer has sent more than planned, the script refuses (an earlier run may have finished,
   and a second run would make a second collection, QB-29) unless `NEW_TAIL=true`.
   ```bash
   EXPECTED_CHAIN_ID=1 PLAN_NONCE=<from step 1> MINT_START=<unix seconds> MINT_END=<unix seconds> TREASURY_FALCON_PK=deploy/1/treasury-falcon.pub TREASURY_SLH_PK=deploy/1/treasury-slh.pub TREASURY_FALCON_SIG=deploy/1/treasury-falcon.sig TREASURY_SLH_SIG=deploy/1/treasury-slh.sig ARTIST_FALCON_PK=deploy/1/artist-falcon.pub ARTIST_SLH_PK=deploy/1/artist-slh.pub forge script script/DeployQuantumBoys.s.sol:DeployQuantumBoys --rpc-url <rpc> --account <deployer> --broadcast --slow
   ```
   Add `--verify` (with an Etherscan API key) to publish the sources.
4. **Re-check** the live contracts, read-only, before announcing them: the same variables, plus
   `QB_BOYS=<QuantumBoys address>`, with `--sig "verifyDeployment()"`. Once the sale has started,
   add `FRESH=false`.

What it checks, refusing on any failure:
- **Before sending:** the chain; the mint dates (seconds, in the future, end after start); the
  key and signature sizes (the artist's keys too, which must not be the treasury's); the deployer's nonce against the plan; the art file (an art file, no
  two Boys alike, and the stand-in refused on mainnet always, and on a test network unless
  `ALLOW_PLACEHOLDER_ART=true`); every transaction fits Ethereum's 2^24 gas cap, with forge's 30%
  margin.
- **After, in the simulation, and again in step 4:** every address holds this repository's
  build, byte for byte (immutables aside, and every copy of one immutable must hold the same value,
  so the getter checks prove them all; the renderer must equal one rebuilt here from the art,
  audit run 3, QB-25); a Seal already at the artist's address is on the artist's keys; the treasury is a Seal on exactly the given keys,
  unused; the Falcon verifier accepts NIST's test vector and refuses it altered; the SLH-DSA
  verifier accepts an OpenSSL signature and refuses it altered; both are launch verifiers,
  trusted, not frozen; the renderer holds exactly the art file (each data contract checked byte
  for byte; no stand-in on mainnet); QuantumBoys is wired and dated as given and unused; the fee
  splitter is this build and pays the treasury and the Seal on the artist's keys; and a
  trial sale in a throwaway copy of the chain: a Boy minted into the treasury is sealed, one minted
  to a plain wallet is not, the treasury gets all of the money, both Boys render within one
  transaction, and so does the Boy with the most to draw after a reveal, dormant and sealed.

**Rehearse it:** `bash script/rehearse-local.sh` runs all four steps on a throwaway local chain
with both real verifiers and throwaway treasury keys (Falcon from the wallet's key tool, SLH-DSA
from OpenSSL), re-checks, prints the gas the launch used, then sells two Boys on the live
contracts and resells one in the built-in market: 10% to the fee splitter, then half each to the
treasury and the artist's Seal address. (The deploy script's `DRY_RUN`, a stand-in Falcon verifier refused on any chain but a
local one, is no longer needed for this.)

## Run

```bash
forge test
python3 -I ../art/test_build_art.py   # the art build
bash script/rehearse-local.sh   # the launch, on a throwaway local chain
cd ../wallet && node --test test/core.test.js test/e2e.test.js   # the wallet, against the real verifiers
```

The NIST vector tests take about 30 seconds. The SLH-DSA fixtures in `test/data/` (NIST's vectors,
OpenSSL keys and signatures) are rebuilt with `python3 -I audit/slhdsa-bench/make_fixtures.py all`
(needs OpenSSL 3.5+). If a contract change moves a digest the end-to-end test signs, that test
says so; rebuild with `make_fixtures.py e2e`. The renderer tests use the stand-in art in
`test/data/art-standin/` (and `art-big/`, which needs three data contracts), so they don't change
when your art goes in; `test/ArtBuild.t.sol` checks whatever is in `../art/build`, and
`forge test --match-contract Previews` draws it into `previews/index.html`, in every state.

## Audit focus

1. `QuantumBoys._isAuthorized` and the transient approvals (tagged with the Seal's run counter):
   can a Boy in a Seal move without that Seal's own action, or in a later action than the one
   that approved?
2. `Seal`: replay across chains, Seals, purposes, nonces and key epochs; the gas floor; the
   executing flag; reentrancy. **The box is the newest part:** can a main-key order run early,
   after an alarm, during a lockdown, or with its main verifier frozen? Can anything act at once
   with the main key alone (ERC-1271 needs both keys)? Can a queuer block an order (the fee is
   capped and never fatal)? Does a lockdown always end (recovery, or both keys)?
3. Recovery and the freeze escapes: can a backup-key thief or a forger on a frozen verifier take
   over or trap a holder? `executeWithBoth`'s same-algorithm rule and the factory's launch-only
   rule matter here.
4. `VerifierRegistry` (no council, **the newest part**): are the canary keys really keys nobody
   can sign for (the Falcon key is 512 coefficients uniform mod q by rejection sampling, in the
   compact NTT form; the SLH-DSA key is 32 hash bytes)? Can anyone freeze a sound verifier, steal
   a proof from the mempool, or drain a bounty they didn't earn? Can an open listing reach any
   Seal that didn't opt in?
5. `QuantumBoys` money: treasury, listing proceeds and the 10% fee, exactly; and
   `RoyaltySplitter` (new 2026-12-07): can its payout be stalled, sent elsewhere, or split other
   than half and half? `buy` pays the fee and the seller before it calls the buyer, and `mint`, `buy`, `withdraw` and `claimProceeds` share one transient lock
   (both since audit run 2, QB-5).
6. `FalconVerifier`: the encodings, the NIST vectors, and ZKNox's core (`ZKNOX_falcon_core.sol`,
   `ZKNOX_HashToPoint.sol`, the NTT files) itself, which ZKNox marks as not yet audited.
7. `SlhDsaVerifier`: SKALE's `SLHDSA.sol` (the SHA2-128s path: H_msg, FORS, WOTS+, the hypertree),
   which its author marks as unaudited. Its halmos proofs (`../vendor/slhdsa-solidity/PROOF.md`) were
   run with solc 0.8.37; this project compiles it with 0.8.36, so here only the tests cover the
   bytecode.
8. `script/DeployQuantumBoys.s.sol`: can any check pass when it shouldn't? It makes 65 checks.
   63 were removed in turn, and each time a test failed. 20 of those always hold with this code, so
   their tests fake a bad answer (a mocked call, or a stand-in that burns gas) to show the check
   stops the launch. The other 2 check the script's own arithmetic, and no test can make them fail
   without changing the script: the Falcon key conversion agrees with NIST's vector decoding (the
   conversion itself is tested on NIST's vectors), and each contract lands at the address the plan
   computed (the deployer's nonce is checked just before). It can't prove this repository
   is the audited one (it compares the deployed code with this build), so deploy from the commit
   you signed off, after `forge build --force`: a partial rebuild can make the code comparison
   refuse a correct launch (see `audit/FINDINGS.md`, "Layered art").
9. `../wallet/`: the digests it signs (it also asks the contract's own view and refuses on a
   mismatch), the Falcon key and signature conversions, the key file and backup code, and the four
   `@noble` packages it uses (pinned in `../wallet/vendor/LOCK.json`). @noble/post-quantum is not
   independently audited, and its Falcon signing makes no side-channel claim.
10. `QuantumBoysRenderer` and `../art/build_art.py` (**the newest part**): the constructor's
    checks of the art file (every offset and length in bounds, every piece number valid, names
    safe to put into JSON as they are, data contracts that start with STOP); the reads across
    data contracts; `comboOf` is a permutation, so no two Boys share art. The builder refuses SVG
    that could run code or load another file (`<script>`, event attributes, outside links,
    entities, CSS @-rules) and keeps each layer's ids and CSS to itself. The hover page is HTML
    and CSS only, no script.
