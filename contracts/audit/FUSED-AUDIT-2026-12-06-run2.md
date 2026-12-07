Completeness: 93 unique (contract, function) in raw, 93 covered in final.

(How that is counted: every raw FINDING and LEAD from both parts was mapped by the lead to one
(contract or file, function) pair, merging spellings of the same thing, for example "buy / withdraw"
and "buy (also list, reveal)". The list of 93 and where each lands in this report is in the lead's
scratch file `audit-work/lead-run2/completeness.py`. Every pair is in section 2, 3, 5 or 6.)

# Quantum Boys: fused audit, run 2, 2026-12-06

## 1. Header

**Your to-dos, in order**

1. **Fix QB-5 before anything else.** Anyone who buys a listed Boy through a small contract can make
   the seller's money go to the treasury instead of the seller. It is a few lines to fix, and the
   contract can never be changed after launch.
2. **Fix QB-6 in `Seal.sol`.** Today a thief who copies only the backup code can win against an
   owner who still has both keys, by sounding the alarm again in front of every rescue. One line
   (`lockdown` should refuse while already locked) restores "both keys beat one key".
3. **Change the treasury signing tool (QB-7)** so it rebuilds what it signs. Until then, a hacked
   planning computer can get both treasury keys to sign away the treasury.
4. **Fix the art checker (QB-8)** before any art file you did not build yourself goes through
   `--check`.
5. **Wallet work before holders use it (QB-9 to QB-13, QB-18, QB-19, QB-21):** pin the factory
   address, never show an unreadable order as "Dead", never show "No orders waiting" when the read
   failed, add a "backup code only" way in, keep the page usable after a verifier freeze.
6. **Decide two things** (both are your call, not bugs you must fix): how much the reveal may
   depend on one block (QB-16), and whether the canary bounty should go to the earliest finder
   (QB-14).
7. Delete the folder `art/__pycache__/` (see the note in section 7). This report did not touch it.

**Date:** 2026-12-06 (run 2; written 2026-12-07 early morning). **Mainnet:** not deployed. **Art:**
the stand-in robots in `art/build`.

**Scope:** the whole of `/Users/user/Desktop/QB`: the contracts in `contracts/src`, the deploy
script and its helpers, the art builder `art/build_art.py` and the renderer, the holder wallet
(`wallet/`: page, core library, `cli.js`), the tests and the documents, and a red-team pass across
all of them. The vendored cryptography (ZKNox Falcon, SKALE SLH-DSA, `@noble`) was read only where
a specialist needed it; it was not audited and never run.

**This run replaces run 1's empty result.** Run 1 (same day) lost all its specialists; its report,
`FUSED-AUDIT-2026-12-06.md`, holds only the art-cleaner review QB-1 to QB-4, which were fixed the
same day. Nothing here repeats those. Numbering here starts at QB-5.

**Roster by track (24 specialists, all returned):**

| Track | Specialists |
| --- | --- |
| Contracts (11) | reveal-random, erc721-market, assembly-lowlevel, extcall-wallet, sig-replay, access-guard, invariant-money, registry-canary, dos-grief, pq-adapters, chain-compiler |
| Art (3) | renderer-output, builder-determinism, svg-sanitizer |
| Wallet (3) | wallet-tx-digests, wallet-keys-supply, wallet-xss-dom |
| Deploy, tests, docs (3) | deploy-golive, test-integrity, docs-vs-code |
| Red team (4) | gap-hunter, redteam-brick, e2e-seam-tracer, redteam-steal |

The run went in two parts. Part 1 was 15 specialists. Part 2 was the other 9, started again after a
server overload stopped them the first time. Both parts read the same code: no source file under
`contracts/src`, `contracts/script`, `wallet/` or `art/` changed after the baseline was written at
23:43 on 2026-12-06 (the lead checked file times; the only newer file is the stray `__pycache__`
noted in section 7). They are treated here as one audit.

**Verify method:** each specialist worked blind (it did not see the baseline files). Every finding
rated medium or higher went to three independent checkers ("lenses"):
- a **trace** lens that reads the code line by line and must pass a five-question false-positive
  gate;
- an **exploit** lens that builds the attack step by step;
- a **baseline** lens that compares the finding with `KNOWN-STATE.md` and `FINDINGS.md` and decides
  whether it is new, already accepted, or by design.

A finding survives if at least 2 of the 3 confirm it. Its final severity here is the majority of
the lenses' severities (the lead says so where it differs from what the specialist first claimed).
One lens failed on a server error (the trace lens for reveal-random's reveal finding); that finding
stands on its two returned lenses, both confirming. Lows and leads were not put through the lenses;
the lead spot-checked the ones that looked worse than their label.

**The lead's own check of the most severe items.** The lead re-read the code for QB-5
(`QuantumBoys.sol` lines 140-147 and 201-219), QB-6 (`Seal.sol` lines 216-223, 251-268, 355-426,
451-491) and QB-7 (`wallet/cli.js` lines 88-97, `DeployQuantumBoys.s.sol` lines 161, 488-496, 669),
and found each one exactly as described. QB-8 was also re-run by the lead: a small script in the
scratch folder calls the real `check_fragment` and the hidden unscoped rule and the hidden
`@font-face` both pass, while the same rule without the trick is refused. Nothing was dropped.

**Verdict, in plain words.** The design holds up better than the code around it. Nobody found a way
to move a sealed Boy without its Seal, to forge or replay a signature, or to break the
post-quantum checks. But the review found one real money bug that anyone can trigger (QB-5: a
buyer can send the seller's payment to the treasury), one design promise that fails under a
simple race (QB-6: a copied backup key can beat an owner who holds both keys, because the alarm
can be sounded again and again), and a treasury signing tool that signs whatever it is handed
(QB-7). The art checker can be walked past by a hand-made file (QB-8). The wallet, the one tool
holders will use, has several places where it tells the holder something reassuring that is not
true at the worst moment (QB-9 to QB-13). Every fix is small and must land before launch, because
the contracts and the art can never change after it. This is not ready for the external audit yet;
it will be once these are in and tested.

## 2. Net-new findings (most severe first)

"Net-new" means the baseline files do not already accept or close it. Each entry says who fired
(which specialists found it on their own), what goes wrong in plain words, the proof, and the fix.
Where specialists proposed different fixes, they are listed as options.

### QB-5. A buyer can send the seller's payment to the treasury (buy calls the buyer before paying the seller)

- **Severity:** High. **Track:** contracts. **Where:** `contracts/src/QuantumBoys.sol:212`
  (`buy`), with `withdraw` at line 142.
- **Fired:** 9 specialists, independently: erc721-market, assembly-lowlevel, extcall-wallet,
  access-guard, invariant-money, dos-grief, gap-hunter, redteam-brick (part 1), redteam-steal
  (part 2). All 27 lens votes: confirmed, high, net-new.
- **What goes wrong.** When someone buys a Boy from the built-in market, `buy` first hands the Boy
  to the buyer's address (line 212) and only then pays the seller (line 213). If the buyer's address
  is a contract, the Boy hand-over calls that contract. At that moment the buyer's ETH is in the
  QuantumBoys contract but not yet written down as owed to the seller. `withdraw()` can be called by
  anyone, has no lock, and sends "balance minus what is owed to sellers" to the treasury. So the
  buyer's contract calls `withdraw()` and the price goes to the treasury. Back in `buy`, the payment
  to the seller fails quietly (there is no ETH left) and the seller is given an IOU that the
  contract cannot pay.
  - Who loses: the seller of any listed Boy, sealed or not. The buyer still gets the Boy for the
    normal price, so anyone can do it at no extra cost.
  - Worse cases: if other sellers have money waiting, this seller is paid out of their money and
    they are left short. Whoever controls the treasury gets every listed Boy for free, since the
    price comes back to them.
  - After the sale ends, no ETH flows into the contract except through `buy`, so the hole is
    permanent. `claimProceeds` reverts and `withdraw` reverts (underflow) from then on.
- **Proof (lead re-checked by reading).** Sale over, contract balance 0. Alice lists Boy 7 at 1 ETH.
  Contract X calls `buy{value: 1 ether}(7, X)`; X's `onERC721Received` calls `withdraw()` and
  returns the right answer. Line 142: 1 ETH minus 0 goes to the treasury (the treasury Seal accepts
  ETH, `Seal.sol:541`). Line 213: paying Alice 1 ETH from a 0 balance returns false without
  reverting. Lines 215-216: Alice is owed 1 ETH, the contract holds 0. Nothing in `contracts/src`
  has a re-entry lock. No test buys into a contract that calls back.
- **Baseline.** `FINDINGS.md` (v2 review) lists "reentrancy in `buy`" as having held up; that review
  predates `withdraw` becoming "everything except listing proceeds" (2026-12-06), which is what
  makes the in-flight price sweepable. It breaks design invariant D6 ("Listing proceeds go only to
  the seller").
- **Fix (options, in the specialists' words):**
  - Option A (erc721-market): settle the money before the callback: `_transfer`, pay or credit the
    seller, emit `Sold`, and only then call `ERC721Utils.checkOnERC721Received`.
  - Option B (assembly-lowlevel, access-guard, gap-hunter, redteam-steal): "reserve the money before
    any external call": add `msg.value` to `proceedsOwed` before `_safeTransfer`, and subtract it
    again once the seller is paid.
  - Option C (extcall-wallet, dos-grief, invariant-money, redteam-brick): one re-entry lock
    (transient storage is available) shared by `mint`, `buy`, `withdraw` and `claimProceeds`.
  - Option D (dos-grief): stop working out the treasury's share from the balance; keep a counter of
    sale money that `mint` adds to and `withdraw` pays out.
  - All agree on a test: a buyer contract that calls `withdraw()` (and `claimProceeds()`) from
    `onERC721Received`, and a re-entering buyer in the invariant handler.
  - Lead's recommendation: A or B, plus C as a second lock.

### QB-6. A copied backup key can cancel every both-keys rescue by sounding the alarm again, then take the Seal after 7 days

- **Severity:** Medium (the most dangerous medium: total loss if it happens). The lens votes split
  24 medium to 5 high. **Track:** contracts (also wallet). **Where:**
  `contracts/src/seal/Seal.sol:216` (`lockdown`), with `executeWithBoth` at lines 251-268 and the
  digest at line 486.
- **Fired:** 10 specialists: extcall-wallet, sig-replay, access-guard, invariant-money, dos-grief,
  wallet-tx-digests, gap-hunter, redteam-brick (part 1), docs-vs-code, e2e-seam-tracer (part 2). All
  30 lens votes confirmed; all net-new.
- **What goes wrong.** The design promises "both keys beat one key": if the backup code is copied,
  an owner who still has both keys stops the thief at once with one both-keys action. But:
  - `lockdown` (the alarm) needs only the backup key and does not check whether the Seal is already
    locked. Each call adds 1 to the Seal's "epoch" (a counter that every signed message includes).
  - Every way the owner has to respond includes the epoch: the both-keys action (line 486), the
    proof for a new backup key (line 490), the owner's own recovery request (line 397). The
    main-key routes are refused while locked (lines 173, 357).
  - The thief's own recovery request is stored and does not depend on the epoch.
  - So the thief sounds the alarm, starts a recovery to their own keys, and each time the owner sends
    a rescue, the thief's bot sends one more alarm ahead of it (about 2.1M gas, around 0.002 ETH at
    1 gwei). The epoch moves, the owner's signatures no longer match, the rescue fails after the
    owner has paid for a roughly 4M-gas Falcon check. After 7 days the thief finishes the recovery
    and owns the Seal and everything in it.
  - The alarm messages can be signed ahead of time for future epochs, so slow SLH-DSA signing is no
    obstacle.
- **Limits (why medium, not high).** It needs a copy of the backup code. It needs the owner's
  rescue to be visible in the public mempool; the wallet sends through the browser wallet's normal
  route (`wallet/core/rpc.js:175`), and nothing in the repository mentions a private relay. An owner
  who sends privately can win, unless the thief bumps the epoch blindly in every block (about 50,400
  blocks over 7 days, roughly 106 billion gas).
- **Proof (lead re-checked).** `lockdown` lines 216-223: trusted check, signature check, then
  `lockedDown = true; epoch = epoch + 1`, with no `if (lockedDown) revert`. The test
  `test_stolenBackup_ownerWithBothKeysStopsItAtOnce` (`test/Box.t.sol`) never lets the thief act
  between the owner signing and the owner's transaction landing.
- **Baseline.** Breaks the reasoning of A1 and meets its reopen clause ("without the owner being
  able to see or stop it with both keys"). Contradicts `FINDINGS.md` B3 ("An owner with both keys
  still stops it at once ... griefing, not theft"). Run 1 listed it only as "not addressed".
- **Same root, weaker (kept in section 5):** a thief with only the main key can void a both-keys
  action by queueing any order first (the nonce is shared). The owner escapes that one by sounding
  the alarm first.
- **Fix (options):**
  - Option A (all ten): `lockdown` reverts, or does nothing, when `lockedDown` is already true. The
    backup key then moves the epoch at most once per alarm, and the owner's rescue signed for that
    epoch cannot be voided by the backup key alone.
  - Option B (invariant-money, e2e-seam-tracer): sign both-keys actions and possession proofs over a
    "key epoch" that only real key changes move; keep a separate alarm counter for orders and
    listings.
  - Option C (access-guard, gap-hunter, redteam-brick, invariant-money): give `executeWithBoth` its
    own nonce so `queue` cannot void it (closes the main-key variant).
  - Option D (sig-replay, dos-grief): add an "expected epoch / nonce" argument checked before the
    signature, so a voided transaction fails for a few thousand gas instead of about 4M.
  - Wallet side (docs-vs-code, redteam-brick, wallet-tx-digests): offer one both-keys "stop the
    recovery" action (`cancelRecovery` + `setBackup` + `endLockdown`), and tell holders to send
    rescues through a private relay.
  - Add a test where the thief sends a second alarm between the owner's signing and inclusion.
- **Chain: QB-6 + QB-21.** QB-21 sends the holder to a "Stop this recovery" button that cannot work
  during a lockdown; QB-6 makes the button that would work fail too.

### QB-7. The treasury's offline signing tool signs whatever digest it is handed, so a swapped `sign-this.bin` can pre-sign a treasury takeover

- **Severity:** Medium. **Track:** wallet / deploy. **Where:** `wallet/cli.js:89` (`readMessage`,
  used by `falcon-sign` and `slh-sign`).
- **Fired:** sig-replay (part 1), wallet-keys-supply (part 2); docs-vs-code raised the same as a
  lead. 6 lens votes confirmed (5 medium, 1 low); net-new.
- **What goes wrong.** Every Seal message has the same shape: a fixed 29-byte prefix and a 32-byte
  hash. What the message is for (create a Seal, move ETH, change keys) is hidden inside the hash.
  `cli.js` checks only the prefix and the length, prints the hash, and signs. The holder is told to
  compare that hash with `plan.json`, which comes from the same online machine that wrote
  `sign-this.bin`. So:
  1. Malware on the planning machine (exactly what offline signing is meant to defend against)
     writes a `sign-this.bin` that holds an `executeWithBoth` digest for the future treasury Seal:
     "replace both keys with the attacker's" or "send the proceeds to the attacker". The treasury
     address, its epoch (0) and nonce (0) are all known before launch.
  2. Both treasury keys sign it offline. The launch then fails (the signatures are not over the
     creation digest). The script's own message ("the deployer's nonce moved since plan() ... Run
     plan() again and sign again", line 669) gives a natural reason for a second, genuine signing.
     The launch then succeeds and passes every check, because nothing on chain is wrong.
  3. After the sale, the attacker submits the first-round signatures. `executeWithBoth` runs at once:
     no 3-day box, works even during a lockdown.
- **Who loses:** the treasury: all sale money (up to 7.68 ETH) and permanent control of the
  treasury Seal. The pre-signed action stays valid until the treasury's first real action uses
  nonce 0.
- **Weaker variant (sig-replay):** only the SLH-DSA key signs a recovery request for attacker keys,
  which starts a 7-day takeover unless the treasury notices.
- **Proof (lead re-checked).** `cli.js` lines 89-96 as described; `plan()` writes both files
  (`DeployQuantumBoys.s.sol:161`); the launch check requires the treasury Seal fresh at nonce 0 and
  epoch 0 (lines 490-496), which makes the attack digest computable in advance. The README's "it
  refuses anything that isn't a Quantum Boys message" is true but useless here: a Seal action is a
  Quantum Boys message. The OpenSSL route in the README checks nothing at all.
- **Baseline.** A9 accepts the browser in the trust path "because the treasury signs with `cli.js`
  offline"; this finding breaks that reasoning (the offline tool trusts the online machine for what
  it signs). The stated trust assumption "the repository deployed from is the audited one" does not
  cover it: the deployed code is genuine.
- **Fix:** make the tool rebuild what it signs. A `create` command that takes the chain id, the
  deployer and nonce (or the factory and implementation addresses) and the other key's public key,
  recomputes the treasury Seal address and the creation digest itself, prints the fields, and
  refuses a `sign-this.bin` that does not match. Keep `--raw` with a loud warning. Give the OpenSSL
  route the same recompute step. Backstop (sig-replay): right after launch, have the treasury make
  one both-keys key rotation from a machine that built the digest itself; that kills anything signed
  for epoch 0 / nonce 0.

### QB-8. The art checker (`--check`) deletes CSS comments before checking, without knowing about CSS strings, so hidden live CSS passes

- **Severity:** Medium. **Track:** art. **Where:** `art/build_art.py:372` (`_css_rules`, used by
  `check_fragment` and `check_art`).
- **Fired:** svg-sanitizer (part 2). 3 of 3 lenses confirmed, medium, net-new. The lead re-ran it.
- **What goes wrong.** Line 372 removes everything between `/*` and `*/` before any check runs. A
  browser does not treat `/*` inside a quoted string (or an unquoted `url(...)`) as a comment. So a
  drawing can hide rules between `x:"/*"` and `y:"*/"`: Python never sees them, the browser obeys
  them, and the stored bytes keep them.
  - Hidden `g{filter:none!important}` beats the renderer's grey filter, so every dormant Boy with that
    piece shows in full colour, and the pre-reveal blur is removed.
  - Hidden `label::after{content:"...";position:fixed}` puts attacker text (a phishing banner) on the
    hover page of every affected Boy. The page's safety line allows inline style.
  - Hidden `@font-face` or outside `url()`s are blocked on the hover page by its safety line and in
    `<img>` views; they load only where a site opens or inlines the SVG.
- **Who it affects.** Only a finished art file the owner did not build (from a contractor or a
  tool), checked with `--check`, which is exactly what the README tells the owner to use for such a
  file. The builder's own output is safe: it writes its CSS back out from what it parsed. Once
  launched, the art can never be changed.
- **Proof (lead re-ran it, scratch `audit-work/lead-run2/spot_css.py`):** the drawing
  `<g class="q0p0-"><style>.q0p0- .a{x:"/*"} g{filter:none!important} svg{filter:none!important} .q0p0- .b{y:"*/"}</style><rect class="a"/></g>`
  passes `check_fragment`; `_css_rules` reports only `.q0p0- .a{x:""}`. The same with a hidden
  `@font-face{src:url(https://...)}` passes. The plain rule `<style>g{filter:none}</style>` is
  refused ("its CSS reaches outside its own layer").
- **Baseline.** Breaks D11 (`--check` keeps a layer's CSS under its own class) and meets A16's
  reopen clause ("A way to get something active or external THROUGH the lists").
- **Fix (options):**
  - Option A (svg-sanitizer, lenses): in `check_fragment`, refuse any `/*` or `*/` in `<style>`
    text (the builder never writes comments) and run `_check_value` on every declaration.
  - Option B (svg-sanitizer, "better still"): require each stored drawing to be byte-identical to
    the builder's own re-serialization of it, so `--check` accepts exactly what the builder can
    produce.
  - Defence in depth (renderer-output, section 5 item R-2): put the drawing into the hover page as
    an `<img>` from a `data:` address instead of inline markup.
- **Chain: QB-8 + R-2 (section 5).** The renderer and the deploy script never look inside drawings,
  so whatever `--check` lets through reaches the hover page unchanged.

### QB-9. The wallet reads the Seal factory from one RPC answer and never pins it, so a lying RPC can send every mint, seal-in and buy to an attacker's address

- **Severity:** Medium. **Track:** wallet. **Where:** `wallet/core/wallet.js:68` (`load`), with
  `sealAddress` / `#same` at lines 89-104.
- **Fired:** wallet-xss-dom (part 2). 3 of 3 confirmed, medium, net-new. Related part-1 leads
  (wallet-tx-digests): "a pasted deployment is validated only against itself" and "the digest
  self-check is answered by the same node".
- **What goes wrong.** `config.js` pins only the QuantumBoys address and the two verifiers. The
  factory, the Seal template ("implementation") and the registry are read from the RPC (the server
  the browser wallet talks to). The wallet's self-check compares its own Seal address with the
  factory's answer, but that factory is the one the RPC named. If the RPC lies about one value,
  `sealFactory()`, and points at an attacker's look-alike factory, the wallet computes a "Seal"
  address the attacker can later take over. The holder mints, seals in or buys into it; the real
  QuantumBoys contract sends the Boys there, not sealed; the attacker deploys code there and sweeps
  them. No key is exposed and nothing on screen looks wrong.
- **Limits.** Needs a hostile or compromised RPC behind an honest browser wallet. Affects Seals
  created while the RPC was lying.
- **Baseline.** A5's reasoning ("the wallet won't send a Boy to an uncreated Seal") is broken: the
  wallet treats an address someone else can claim as a created Seal. A5's reopen clause names this.
- **Fix:** pin the factory, implementation and registry in `DEPLOYMENTS` (all are fixed on chain),
  refuse to run if the chain reports others, compute Seal addresses only from the pinned values,
  and in `openKey` check the key file's Seal address against the pinned factory's `isSeal`.
  Optionally check the code hashes.

### QB-10. The waiting-orders panel calls a live order "Dead" when it was queued through any other contract

- **Severity:** Medium (lens votes 11 medium, 4 low). **Track:** wallet. **Where:**
  `wallet/app.js:616` (`renderOrders`, `const live = o.decoded`), fed by `wallet/core/wallet.js:221`
  (`orders`).
- **Fired:** 5 specialists: wallet-tx-digests (part 1); wallet-keys-supply, wallet-xss-dom,
  docs-vs-code, e2e-seam-tracer (part 2). All confirmed; net-new.
- **What goes wrong.** The page reads an order's contents back from the transaction that queued it,
  but only when that transaction was sent straight to the Seal. A thief with the main key sends
  `queue` through any forwarding contract (a public multicall is enough), or the node returns no
  transaction. Then "could not read" is treated as "can never run", and the card says "Could not
  read what this order does." and "Dead: a key changed or the alarm sounded since it was signed.",
  with "Run it" greyed out. On chain the order is live and runs after 3 days. The red "Not made on
  this device ... sound the alarm" notice still shows, which is why some lenses said low; but
  genuinely dead orders also show red-and-Dead, and holders who use two devices see red for their
  own orders, so "Dead" reads as "harmless".
- **Also:** a holder whose own queue went through a smart account or relayer sees their own order
  as Dead and can never press "Run it" (the page stores only the order id, `app.js:536`).
- **Fix:** treat "could not decode" as "live, contents unknown, can run after <date>: sound the
  alarm unless you made it"; call an order dead only after showing its epoch moved. Store each
  order's calls and terms locally when it is queued. Sign box orders with `relayer` = the connected
  account (wallet-tx-digests), so a griefer cannot re-send the holder's own queue through a
  forwarder.

### QB-11. If reading orders fails, the panel says "No orders waiting."

- **Severity:** Medium. **Track:** wallet. **Where:** `wallet/app.js:604` (`renderOrders`); the read
  is `wallet/core/wallet.js:211-233` (`orders`).
- **Fired:** wallet-tx-digests (part 1), wallet-xss-dom (part 2), with leads from
  wallet-keys-supply, docs-vs-code and e2e-seam-tracer. All 6 lens votes confirmed, medium,
  net-new.
- **What goes wrong.** The page asks the node for every `OrderQueued` event since the deployment
  block (block 0 for a pasted deployment) in one query, then makes two or three calls per event.
  Many nodes cap how wide an event query may be, or rate-limit. If the query or any one follow-up
  call fails, the page writes one line in the Activity log at the bottom and shows "No orders
  waiting." in the box, while a thief's order sits there. The Boys list has a fallback for the same
  failure, so the page looks healthy. Nothing polls or re-checks.
- **Baseline.** Not covered by A14 (no watcher). It undermines the `FINDINGS.md` answer "waiting
  orders not made on this device are shown in red".
- **Fix:** on failure show, inside the orders panel, "Could not check for waiting orders: do not
  assume there are none". Query events in block ranges, keep one failed entry from dropping the
  rest, add a refresh button and a "last checked" time. Ship `config.js` with `fromBlock` filled in.

### QB-12. With only the backup code, the wallet cannot sound the alarm or start a recovery

- **Severity:** Medium. **Track:** wallet. **Where:** `wallet/app.js:384` (`refresh`), with
  `openKey` line 329, `soundAlarm` 634, `startRecovery` 681.
- **Fired:** wallet-tx-digests (part 1), wallet-xss-dom and e2e-seam-tracer (part 2). All 9 lens
  votes confirmed, medium, net-new.
- **What goes wrong.** The page learns which Seal is yours only by opening the main key file with
  its password. Without that, the "Alarm and recovery" section stays hidden, and no field takes a
  Seal address. So the two people the backup code exists for, someone who lost the key file and
  someone who forgot its password, cannot use it in the shipped wallet. The page's own text says
  the opposite ("if you forget it, use the backup code to recover", line 289). `cli.js` builds no
  alarm or recovery transaction. Worst case: a stolen laptop with the only key file; the owner has
  the paper code but cannot sound the alarm inside the thief's 3 days.
- **Limits.** The contract path works; a technical holder can build the transactions by hand. A
  watchtower alarm file made earlier still works.
- **Fix:** add a "Use my backup code only" entry: ask for the Seal address (or find it by scanning
  `SealCreated` for the backup key hash), check the code against that Seal's backup key, then offer
  the alarm, the watchtower file and "start a recovery" (with a new main key file). Show the Seal
  address next to the backup code so it is written on the same paper.

### QB-13. After either launch verifier is frozen, the wallet refuses to load, and it can only make keys on the launch verifiers

- **Severity:** Medium. **Track:** wallet. **Where:** `wallet/core/wallet.js:79` (`load`), with
  `newMainKeyFile` in `wallet/app.js:292`.
- **Fired:** registry-canary, wallet-tx-digests, redteam-brick (part 1), e2e-seam-tracer (part 2).
  All confirmed; lens majority medium; net-new.
- **What goes wrong.** The contracts keep two ways out of a frozen verifier: both keys together, or
  a recovery by the backup key onto any trusted verifier. The page checks both launch verifiers at
  start and stops if either is frozen, so no key file opens and no action can be sent. Even with
  that check removed, every new main key the page makes is a Falcon key on the launch Falcon
  verifier, which the contract refuses after a Falcon freeze (`Seal.sol:330, 380`). Worst case
  (SLH-DSA verifier frozen): every alarm stops counting, so main-key thieves stopped earlier can
  queue again, and the owner has 3 days to answer with a page that will not open.
- **Fix:** turn the frozen check into a warning that only blocks creating new Seals on that
  verifier; let recovery and key changes pick any verifier the registry reports as trusted for the
  right algorithm, including an SLH-DSA main key; add an end-to-end test that freezes each launch
  verifier and then leaves with both keys and by recovery.

### QB-14. The canary-proof commitment only has to be one block old, so whoever can delay the honest reveal by one block takes the bounty

- **Severity:** Medium (no money at stake today: bounties launch empty, A3). **Track:** contracts.
  **Where:** `contracts/src/seal/VerifierRegistry.sol:145` (`prove`, with `commit` at 115-120).
- **Fired:** registry-canary (part 1), chain-compiler and redteam-steal (part 2); also as lows or
  leads by access-guard, invariant-money, sig-replay, dos-grief, redteam-brick. 9 lens votes
  confirmed (6 medium, 3 low); net-new.
- **What goes wrong.** The honest prover commits, then sends `prove`, which makes the forgery
  public. Anyone can commit the same proof under their own name. If the honest `prove` misses the
  next block (the block builder leaves it out, its tip is too low, or someone fills the block), the
  copier proves first a block later and is paid the whole bounty; the honest call reverts "Frozen".
  The verifier is still frozen, so holders are safe; the reward, the only reason the no-council
  design gives anyone to disclose a break, goes to the wrong person. The code comment (lines 25-26)
  and `FINDINGS.md` C3 promise "Commit-reveal stops mempool copying".
- **Fix (options):**
  - Option A (chain-compiler, sig-replay, dos-grief, invariant-money): require the commitment to be
    many blocks old (for example 32 to 64), so copying needs sustained censorship.
  - Option B (registry-canary, redteam-steal, access-guard, chain-compiler): freeze at once, but hold
    the bounty for a contest window (the old canary ladder used 7 days), during which a proof of the
    same thing with an older commitment replaces the claimant.
  - Both: tell provers to send `prove` privately and to compute the commitment on their own machine.

### QB-15. A Seal action run inside another action of the same Seal keeps its approvals alive after it ends

- **Severity:** Low. **Track:** contracts. **Where:** `contracts/src/seal/Seal.sol:455` and `:467`
  (`_run`), with `QuantumBoys._isAuthorized` / `_action` (`QuantumBoys.sol:272-285`).
- **Fired:** extcall-wallet, access-guard (part 1, verified); also as leads or lows by
  erc721-market, assembly-lowlevel, gap-hunter, invariant-money, redteam-brick, chain-compiler,
  redteam-steal, test-integrity. All 6 lens votes confirmed, low, net-new.
- **What goes wrong.** An approval a Seal gives is tagged with its action counter (`runs`) and
  honoured while the Seal is executing. `run()` is open to anyone, so a contract that one action
  calls can run a second ready order of the same Seal inside the first. After the inner one ends,
  "executing" is put back to true but the counter keeps the inner value, so the inner action's
  approvals stay valid for the rest of the outer one. The README and D1 say an approval "dies with
  the action, even if someone runs a second action of the same Seal in the same transaction"; that
  holds in sequence, not when nested.
- **Limits.** Harm needs an approved operator that lets a third party move the Seal's tokens (the
  project's own test mock `OfferMarket.sweep` does; Seaport does not). Otherwise the effect is only
  that the outer action reverts.
- **Fix (options):** Option A (access-guard, assembly-lowlevel, erc721-market): refuse to start
  `_run` while already executing. Option B (extcall-wallet, gap-hunter, invariant-money,
  test-integrity): keep a transient "current action id", restore the outer id on exit, and have
  QuantumBoys compare against it. Option C (redteam-brick): bump `runs` again when an inner action
  returns. Add a nested-run test. In the wallet, accept offers with `approve(market, id)` for one Boy
  rather than `setApprovalForAll`.

### QB-16. Whoever builds the reveal block can choose its hash, and with it which Boy gets the rarest art

- **Severity:** Low (lens majority; your decision is needed before launch because it cannot change
  later). **Track:** contracts. **Where:** `contracts/src/QuantumBoys.sol:168` (`reveal`), with
  `startReveal` line 157 and `QuantumBoysRenderer.comboOf` lines 183-187.
- **Fired:** reveal-random and erc721-market (part 1, verified), chain-compiler (part 2, verified);
  also redteam-brick, invariant-money, gap-hunter (part 1) and redteam-steal, e2e-seam-tracer (part
  2) as lows or leads.
- **What goes wrong.** The reveal is one number from 0 to 511 taken from one block's hash. The
  party that assembles that block writes its header (the free "extraData" field, transaction
  order), so it can try a few hundred versions in well under a second and publish the one that puts
  the rarest combination on a Boy it holds. Since MEV-boost, that party is usually a block builder
  that bought the slot in an auction, not the validator. It needs no Boys in advance: it can include
  its own `buy()` of a cheap listed Boy in that same block and grind that one into the rarest (chain
  with QB-17). `startReveal` is open to anyone and gives 5 blocks' notice, and validators know their
  slots ahead of time, so the caller can also pick who builds that block. Grinding demonstrated:
  chain-compiler's `grind_reveal.py` hit a wanted offset in 11 to 1,056 header hashes;
  reveal-random's `grind.py` reached every offset within 3,741.
- **Baseline.** A7 accepts that "the proposer of that block can bias it"; that part is a
  confirmation (section 3). The builder (a non-proposer who buys the slot for about one block's
  value) is what A7's reopen clause names: "A cheaper way to choose the outcome than proposing the
  reveal block". Gain is rarity in a 0.015 ETH collection; no ETH or Boy is taken, which is why the
  lenses mostly said low.
- **Fix (options, strongest first):** Option A (reveal-random, chain-compiler): a verifiable random
  service (VRF). Option B (reveal-random, chain-compiler): the beacon chain's RANDAO value for a slot
  fixed at `startReveal`, proven through the EIP-4788 beacon-roots contract; that leaves only a
  one-bit "skip my block" bias. Option C (reveal-random, minimum): make `REVEAL_DELAY` longer than the
  proposer look-ahead (65 blocks or more, still under 256) and say in the README that the block's
  builder can choose the result. Option D (redteam-brick, erc721-market): mix in a value committed
  before the sale ended (a treasury commit-reveal). Also (reveal-random lead): reveal with a shuffle
  rather than one rotation, and ship a reveal bot or button so a lapse is rare.

### QB-17. Listings priced before the reveal stay buyable once the result can be computed; a sealed seller cannot pull them in time

- **Severity:** Low. **Track:** contracts. **Where:** `contracts/src/QuantumBoys.sol:201` (`buy`),
  with `list` 183-190 and `REVEAL_DELAY` line 37.
- **Fired:** reveal-random (part 1, verified), chain-compiler (part 2, verified); also gap-hunter,
  erc721-market, redteam-steal, e2e-seam-tracer as lows or leads. All 6 lens votes confirmed, low,
  net-new.
- **What goes wrong.** From the moment the reveal block exists, anyone (even a contract, on chain)
  can work out every Boy's art, before `reveal()` is called. `buy` never looks at the reveal state.
  A sniper buys only the listed Boys that turn out rare, at the blind price set before the reveal.
  A sealed seller with only the main key needs a 3-day order to cancel; a plain seller has about a
  minute. A list order queued before the reveal can also be run by anyone after it.
- **Why low.** The seller chose a fixed price for an unknown Boy, and this happens on every NFT
  market at reveal. What this contract adds is the 3-day cancel for sealed sellers and no warning.
- **Fix:** in `buy`, refuse while a reveal is pending (`revealBlock != 0 && revealSeed == 0`), and
  treat listings made before the reveal as expired once the seed is set (one "listed before reveal"
  bit, or a listing era that `reveal` bumps). Pausing alone is not enough: `reveal` and `buy` can
  share a transaction. Alternatively or as well (erc721-market): let the main key end a listing at
  once with a cancel-only signature. Warn in the wallet about list orders queued before the reveal.

### QB-18. Order cards never show the order's fee and who gets it, so a fee-only drain looks empty or harmless

- **Severity:** Low (lens majority). **Track:** wallet. **Where:** `wallet/app.js:621`
  (`renderOrders` / `describe`).
- **Fired:** wallet-tx-digests (part 1, low), wallet-xss-dom (part 2, verified). Net-new.
- **What goes wrong.** An order's terms include a fee paid from the Seal to whoever queued it, with
  no upper limit (`Seal.sol:472-476`). The card shows only the order's calls. A thief with the main
  key queues an order with no calls, or just "Collect money from sales", and a fee equal to the
  whole ETH balance. The card shows nothing alarming beyond the red notice; after 3 days the Seal
  pays the thief. The card's own "Run it" button would pay it too.
- **Fix:** show the fee in ETH, its payee (`queuedBy`), the relayer and the deadline on every card;
  flag any non-zero fee in red (the wallet itself always uses 0); ask before running a foreign order
  with a fee.

### QB-19. "Buy" sends the price read at click time, not the price the buyer was shown and confirmed

- **Severity:** Low (lens majority; one lens said medium). **Track:** wallet. **Where:**
  `wallet/core/wallet.js:357` (`buy`), called from `lookUpListing` in `wallet/app.js:762-771`.
- **Fired:** wallet-tx-digests (part 1, low), wallet-xss-dom (part 2, verified). Net-new.
- **What goes wrong.** The buyer looks up a listing at 0.1 ETH and the result stays on screen. The
  seller re-lists at 2 ETH. The buyer clicks Buy; the page's dialog still says "Pay 0.1 ETH", but
  the wallet re-reads the listing and sends 2 ETH. The contract's exact-price rule would have
  protected the buyer if the confirmed price had been sent. Only the browser wallet's own popup shows
  the real amount, and the page tells users that popup "only pays the gas".
- **Fix:** pass the confirmed seller and price into `wallet.buy`; refuse, or ask again, if either
  changed; re-check expiry (and for a Seal seller its epoch and protection) before sending.

### QB-20. One wei sent to the future QuantumBoys address makes the launch script refuse to launch

- **Severity:** Low (lens majority; the trace lens said medium). **Track:** deploy. **Where:**
  `contracts/script/DeployQuantumBoys.s.sol:522` (`check`), and `_trialSale` line 543.
- **Fired:** deploy-golive (part 2, verified), redteam-brick (part 1, low). Net-new.
- **What goes wrong.** The fresh-launch check requires the new QuantumBoys contract to hold exactly
  0 ETH. Its address follows from the deployer's address and nonce, and anyone can send ETH to an
  address before a contract is there. With 1 wei waiting, the simulation fails ("QuantumBoys already
  used") and nothing is sent. Removing that line alone is not enough: the trial sale expects the
  treasury to gain exactly 2 x price. The attacker needs to know the deployer address in advance
  (a stopped run, a Sepolia rehearsal from the same account, or a published `plan.json`). Ways out
  cost a new two-key signing, a new deployer, or burning nonces at the same cost as the attacker.
  No money is lost.
- **Fix:** keep `totalMinted() == 0` as the freshness test and drop the zero-balance requirement (or
  require balance == `proceedsOwed()`); in the trial sale, read the Boys balance B first and require
  the treasury's gain to equal B + 2 x price. Use a fresh deployer account that has never been used
  elsewhere.

### QB-21. The wallet tells holders the main key or a cancel file can stop a backup-key recovery; one alarm defeats both

- **Severity:** Low (wording, but on the alarm decision). **Track:** wallet / docs. **Where:**
  `wallet/index.html:125-127`, `wallet/app.js:228` and `:426` (`renderStatus` / `stopRecovery` /
  `showNewBackupCode`).
- **Fired:** docs-vs-code (part 2, verified); wallet-tx-digests (part 1) and wallet-xss-dom (part 2)
  as lows. Net-new.
- **What goes wrong.** Three places say the main key stops an unwanted recovery ("after 7 days
  unless your main key stops them"; "The main key can stop it during that time"; a "Stop this
  recovery" button, "it acts at once"). A backup-key thief simply sounds the alarm first: the button's
  transaction then always fails (`Seal.sol:357`), the cancel file fails too, and "Lift the lockdown"
  leaves the recovery pending. The working remedy, a both-keys action, is never pointed to. The
  contract and README say the opposite of the wallet. (A second recovery request also retires a
  cancel file made for one request number; without a lockdown, the live button still works.)
- **Baseline.** Weakens A1's own "why accepted" (it cites this button and file as the mitigation).
- **Fix:** correct the three texts (the main key can stop a recovery only while the Seal is not
  locked down; a cancel file covers one request); hide or relabel the button while locked; add one
  both-keys action "replace the backup key, cancel the recovery, lift the lockdown".

## 3. Confirmations (already accepted, closed or designed)

These were found again by specialists working blind. They are real, but the baseline already holds
them, so they are not new findings.

| Found again | Classification | Baseline row |
| --- | --- | --- |
| The proposer of the reveal block can pick the offset (erc721-market; reveal-random) | ACCEPTED-RESIDUAL | A7 "The proposer of that block can bias it." (The builder case is QB-16.) |
| A missed 256-block reveal window is a free re-draw; only someone who has seen the result decides whether to reveal (reveal-random lead, redteam-brick) | ACCEPTED-RESIDUAL | A7 "If nobody reveals within 256 blocks it is scheduled again." Reveal-random suggests EIP-2935 history and a shipped reveal bot to make lapses rare (section 5). |
| A thief with only the backup key beats an owner with only the main key; the cancel file is retired by one alarm or a second request (sig-replay, invariant-money) | ACCEPTED-RESIDUAL | A1, A14 "against a backup-key thief (who locks down first) it can only tell the holder". The wallet wording is QB-21. |
| The box protects only holders who look within 3 days; nothing alerts them (docs-vs-code, refuted) | ACCEPTED-RESIDUAL | A14. QB-10, QB-11, QB-12 make the one thing holders look at less reliable. |
| The backup code is typed into the same browser as the main key (docs-vs-code, refuted) | ACCEPTED-RESIDUAL | A9 "the browser is in the trust path". |
| Bounties launch empty, so a forger may loot first and claim later (registry-canary lead, docs-vs-code lead) | ACCEPTED-RESIDUAL | A3, and C2 "A secret break". |
| Weights honoured only roughly; a rare piece can end up on no Boy (builder-determinism) | ACCEPTED-RESIDUAL | A15. New detail worth a warning (section 5): with few possible combinations the weights are flattened almost to equal. |
| The 10-per-wallet cap is per sending account; 52 fresh accounts take the whole sale in one block (reveal-random, erc721-market, access-guard, invariant-money, redteam-brick, docs-vs-code) | DESIGN-INVARIANT | D7 "10 per wallet (the transaction sender ...)"; FINDINGS row 44. Two side effects are not in the baseline and are in section 5 (H-1). |
| Seal mints through one relayer shared its cap | CLOSED | R4 (now counted per Seal). Smart-account users other than Seals still share a bundler's cap (H-1). |
| A sealed Boy's built-in listing does not show on OpenSea | DESIGN | A6. |
| Unaudited ZKNox and SKALE cores; noble unaudited | ACCEPTED-RESIDUAL | A8, A9. |
| Deploy code comparison refuses after a partial rebuild | ACCEPTED-RESIDUAL | A11. |

## 4. Refuted findings

Part 1 refuted nothing at medium or higher. One part-1 finding (erc721-market's reveal offset) had
one refuting lens (baseline: accepted under A7) but kept 2 of 3 and is folded into QB-16 and the
confirmation table. Part 2 refuted two:

| Finding | Who | Why refuted |
| --- | --- | --- |
| "The wallet sends the backup key into the same browser as the main key and makes 'Both keys, now' the default, contrary to 'backup kept offline'" (`wallet/app.js:532`) | docs-vs-code | 2 of 3 lenses refuted. Malware on the holder's machine seeing both keys is accepted residual A9 ("A malicious extension or a compromised machine sees the keys while they are open"); the button is not the default for the Enter key. No file:line reason to reopen. |
| "The box only protects a holder who checks for unknown orders every 3 days, and no document says so" (`contracts/README.md:78`) | docs-vs-code | 3 of 3 refuted. That is how any time lock works (design D2), it is accepted as A14, and `montecarlo/RESULTS.md` already says it. Not reopened; but note that QB-10 to QB-12 weaken the holder's only view of the box. |

## 5. Low and info hardening list (deduplicated, not lens-verified)

Short items. Each names its place in the code. "(spec)" lists who reported it.

**QuantumBoys and the renderer**
- **H-1 `QuantumBoys.mint` (tx.origin cap), line 124.** Besides the designed "fresh accounts" limit:
  (a) any contract a buyer calls during the sale can call `mint` with its own ETH and use up that
  buyer's 10; (b) smart-account (ERC-4337) and sponsored users share one bundler's 10, and a griefer
  can use it up. (reveal-random, erc721-market, extcall-wallet, access-guard, invariant-money,
  dos-grief, redteam-brick, chain-compiler, docs-vs-code, e2e-seam-tracer.) Options: Option A
  (access-guard) require `msg.sender == tx.origin` unless the caller is a Seal; Option B
  (invariant-money, dos-grief) count `msg.sender` and let a contract mint only for itself; Option C
  (erc721-market, docs-vs-code) keep it and say plainly it is a per-account courtesy limit. The
  wallet's "minted so far" shows the connected account, not `tx.origin` (`renderMintFacts`).
- **H-2 `cancelListing` / `list`:** a sealed Boy's listing takes 3 days to end with the main key,
  in public, so a queued cancel or reprice can be bought around. Tell holders in the listing dialog.
  (erc721-market)
- **H-3 `_update` / `refreshMetadata`:** a freeze or a Seal's key change flips Boys between grey and
  colour with no ERC-4906 event; run a bot on those events or add a per-Boy refresh. (erc721-market)
- **H-4 `approve` / `setApprovalForAll`:** a Seal's approvals emit "approved" but expire silently,
  so indexers show approvals that do not exist; have the wallet end accept-offer actions with a
  revoke. (erc721-market)
- **H-5 `claimProceeds`:** pays only `msg.sender`; a seller contract that cannot take ETH can never
  collect. Add `claimProceeds(to)`. (erc721-market)
- **H-6 `mint` / `_update` / `buy` to the Seal template address:** only `mint` refuses it; Boys and
  ETH sent there by their owner are stuck. (redteam-brick)
- **H-7 Renderer comments, `QuantumBoysRenderer.sol:20-21`:** still promise "a glowing frame with 8
  crystal shards" that the code does not draw; the on-chain `DESCRIPTION` (line 40) says "Sealed
  while it sits in a Seal" (not true on a frozen verifier) and "hover to see colours" (no hover page
  before the reveal). Both are fixed forever once deployed; correct them now. (erc721-market,
  docs-vs-code)
- **R-1 Renderer `_name`:** a hand-made art file can add a layer named "State", so a dormant Boy
  also shows "State: Sealed"; the builder refuses it, nothing downstream does. Refuse reserved and
  duplicate layer names in the constructor and in `--check`. (renderer-output, svg-sanitizer)
- **R-2 Renderer `_page`:** drawings are pasted into the hover page as markup, and neither the
  constructor nor the deploy script looks inside them; a hand-made file can navigate the page away
  (a link or a refresh tag; the safety line has no rule for navigation). Options: Option A
  (renderer-output) put the drawing in as `<img src="data:...">`; Option B (e2e-seam-tracer) make
  the deploy require proof that `--check` passed on this exact file (its hash). Chain with QB-8.

**Seal and the registry**
- **H-8 `Seal.queue` / `executeWithBoth`:** one nonce for both, so a main-key thief can void each
  both-keys action by queueing first, until the owner sounds the alarm. Separate nonce (QB-6 Option
  C). (extcall-wallet, sig-replay, dos-grief, access-guard, gap-hunter, redteam-brick)
- **H-9 `Seal.queue` copied from the mempool:** with `relayer` = anyone (the wallet default), a
  copier lands the order first, becomes the fee payee, and the original sender burns about 4M gas.
  Name the submitter as relayer; check an expected nonce before the signature. (sig-replay,
  dos-grief)
- **H-10 `Seal.run`:** waiting orders run in any order, at any time up to their deadline (10 days
  after signing by default); a "correcting" order does not supersede an earlier one. Warn in the
  wallet, or let an order name the orders it replaces. (sig-replay, invariant-money, dos-grief)
- **H-11 `Seal._setBackup` / `locked`:** does not clear `lockedDown`. So the README's "one both-keys
  action ... lifts any lockdown" needs a second action, and an alarm that "stopped counting" after a
  freeze comes back when the backup moves to a new verifier. Clear it in `_setBackup`, or have the
  wallet add `endLockdown`. (gap-hunter, registry-canary, dos-grief, invariant-money, docs-vs-code)
- **H-12 `Seal.lockdown` never expires:** a pre-signed alarm sent after the backup key is lost
  freezes the Seal for good. (dos-grief)
- **H-13 `VerifierRegistry.commitmentFor` / `prove`:** a revealed canary proof also works against
  every other verifier of the same algorithm, so a copier collects their bounties. Not possible at
  launch (one of each). (gap-hunter)
- **H-14 Contract test/doc gaps:** README gas text says "every step checks at most two signatures"
  and "run it 3 days later: no signature", both false for key changes (setMain + setBackup is about
  12.4M gas); `config.js` shows 6.3M for "New main key". `canary/README.md` still describes the
  dropped ladder as funded and launched. (docs-vs-code)

**Deploy script**
- **H-15 `deploy` (re-run):** a re-run sends all art contracts, the renderer and QuantumBoys again;
  after a receipt time-out a second live collection can appear. `FINDINGS.md` says "QuantumBoys
  comes last, so it exists only once the run is complete", which a time-out after QuantumBoys was
  mined defeats. Reuse what exists, or point to `forge --resume`. (docs-vs-code, redteam-brick)
- **H-16 `checkArt` (stand-in flag):** the only test is bit 0 of byte 7, set by the builder when a
  source file contains a comment marker. Editing that one byte, or running the stand-in files
  through an SVG/PNG optimiser (which strips the marker while the drawings stay byte-identical),
  launches the robots on mainnet. This meets A13's reopen wording ("clear the flag on stand-in art
  without changing the art"); the lead re-read `DeployQuantumBoys.s.sol:390` and `build_art.py:740`
  and they match. Also refuse on mainnet the known hashes of the stand-in builds. (renderer-output,
  builder-determinism, docs-vs-code, deploy-golive) Related: one copied stand-in file flags real art
  without naming the file. (builder-determinism)
- **H-17 `_differentBoys`:** compares piece numbers, not drawings, so look-alike Boys (or a file
  whose 512 Boys are identical) pass. Compare drawn bytes and names; refuse duplicate drawings in the
  builder. (renderer-output, builder-determinism, deploy-golive)
- **H-18 Launch gas multiplier:** the script checks the cap with its own `GAS_ESTIMATE_MULTIPLIER`,
  not forge's flag; set above about 250 without the variable, the treasury transaction exceeds the
  cap mid-launch (a re-run recovers). (deploy-golive)

**Art builder** (all builder-determinism unless noted)
- Pieces sort differently on Windows, and the seed hashes raw file bytes, so a CRLF checkout or a
  Windows rebuild gives different Boys from the same art. Sort by name text; seed from the stored
  drawings; add `.gitattributes`.
- `rules.txt` is found only by its exact name ("Rules.txt" on Linux, "rules.txt.txt" are skipped
  silently); unrecognised files and sub-folders are ignored. Refuse unknowns; print the rule count.
- With few possible combinations the weights flatten towards equal (A15 detail); warn and print
  asked vs real share.
- A layer weight over 2^64 hangs the build; superscript digits or a UTF-16 rules file end in a
  traceback; viewBox over 64 characters passes the builder but fails the renderer; `art.json`
  records the builder's home folder path; without an unrevealed picture the blurred Boy can be a
  combination the rules forbid.

**Wallet**
- **H-19 `askAddress`:** a mistyped mixed-case address is accepted and shown back with a fresh,
  valid-looking checksum. Enforce EIP-55 when the input has mixed case. (wallet-tx-digests,
  wallet-xss-dom)
- **H-20 `act` / `rememberOrder`:** an order is remembered as "made here" only after its receipt is
  seen, so a sped-up or timed-out queue later shows as a red foreign order (false alarms teach
  holders to ignore the real one). Store the id before sending. (wallet-tx-digests, wallet-xss-dom)
- **H-21 `renderStatus`:** decides "this recovery is mine" by key hash only, not verifier.
  (wallet-tx-digests)
- **H-22 Treasury spend path, `cli.js` key files / `openKey`:** cli-made key files carry no chain or
  Seal, so the wallet refuses them, and `cli.js` outputs only the 666-byte standard Falcon signature,
  not the compact form Seal actions need. The treasury has no documented way to spend its proceeds.
  (e2e-seam-tracer, docs-vs-code)
- **H-23 Docs:** the wallet README says a node that will not serve old events "falls back"; only the
  Boys list does. (wallet-tx-digests, docs-vs-code)

## 6. Leads for manual review (not scored)

Partial paths or code smells. They need a decision or a test, not a verdict.

**Contracts and verifiers**
1. **Canary keys only catch forgeries that need no secret** (`VerifierRegistry.canaryKey`;
   gap-hunter, registry-canary; and test-integrity's `Base.t.sol` lead, rated medium by it). A break
   that recovers real Falcon secret keys from public keys, or a verifier flaw that needs one valid
   signature to start from (every Seal's backup signature is public in `createSeal` calldata), works
   on holders but cannot be shown on a canary, so nothing freezes. That is A2's reopen clause ("A
   break that can't be shown on a canary key but works on holders' keys"). Decide whether to document
   it as a limit or add a second freeze trigger; add a test verifier with a signature-reuse flaw.
2. **`_bothKeysAllowed` after the backup verifier is frozen** (invariant-money): different algorithm
   labels skip the registry, so a stolen main key plus a forged backup signature acts at once, with
   no box and no alarm, until a new SLH-DSA verifier is listed (30 days).
3. **One SLH-DSA verifier at launch** (`_requireBackupVerifier`; registry-canary, redteam-brick):
   after a freeze no Seal has a working backup for at least 30 days, and after a Falcon freeze every
   Seal ends with both keys on that one verifier. List a second independent SLH-DSA verifier early.
4. **Backup-key messages carry no deadline** (`recoveryDigest` / `lockdownDigest`; sig-replay).
5. **`isValidSignature` accepts many byte encodings of one signature** (pq-adapters).
6. **Falcon keys with a public trapdoor (h = 111) pass possession** (`FalconVerifier.verify`;
   pq-adapters); only whoever registers such a key is exposed.
7. **Registry trust is code-hash, not behaviour; labels are the lister's word** (`list`, `_list`;
   access-guard, registry-canary). The wallet should offer reviewed verifiers only.
8. **`Terms.minGas` floor is approximate and first-call only** (`Seal._run`; chain-compiler).
9. **Renderer data contracts could be self-destructed in their creation transaction** if the
   renderer were built in the same transaction (`QuantumBoysRenderer` constructor;
   assembly-lowlevel). `verifyDeployment` covers it in practice; document it.
10. **Compiler pin 0.8.36 via-IR** while the SLH-DSA proofs fix 0.8.37 (`foundry.toml`;
    chain-compiler). Read 0.8.37's bug list and consider moving.
11. **Reveal order and sale length** (`startReveal`, `comboOf`; reveal-random): one rotation keeps
    the builder's table order; nothing checks the table against the picking rule; a slow sale waits
    up to 366 days for the reveal.

**Deploy script**
12. **Biggest-Boy gas check** (`_trialSale`; dos-grief, renderer-output, deploy-golive,
    chain-compiler). Three specialists say it measures the renderer directly and misses the extra
    copies in `QuantumBoys.tokenURI` (too lenient near the cap); chain-compiler says it measures
    inside a frame already holding about 2.4 MB, which overstates cost (too strict). Measure through
    `d.boys.tokenURI` after a simulated reveal, in a fresh frame, with a margin.
13. **`verifyDeployment` blind spots** (`_sameCode`, `check`, `_launch`, `deploymentOf`;
    deploy-golive, redteam-steal, test-integrity): masked renderer immutables are not all checked;
    extra launch verifiers in the registry constructor are not detected; several checks compare a
    value with itself; the README's "every check removed in turn" claim misses at least 16 messages.
14. **The renderer constructor's own gas** rises with the square of the art size; above about
    1.8-2.2 MB it fails only at `run()` (builder-determinism).

**Art builder**
15. Animated PNG/GIF/WebP layers pass (a hidden frame can appear hours later); rendering bombs (`<use>`
    fan-out, huge filter settings) pass; references to ids a layer does not define stay unprefixed;
    style attributes may contain `{ } &`; control characters in file names reach the terminal
    (svg-sanitizer). `art/build` is never checked to be the build of the current layer files; the
    stand-in PNG depends on the machine's zlib (builder-determinism).

**Wallet**
16. **Origin isolation** (`serve.js` port 8080, `localStorage`; wallet-keys-supply and
    wallet-xss-dom, both rated medium as leads): anything else ever served at
    `http://127.0.0.1:8080` shares the origin, can read the locked key files, mark a thief's order
    as "made here", or install a service worker that captures the password and backup code. Serve on
    a dedicated origin; do not keep key files by default.
17. **Hostile RPC supplies nonce, epoch and time** (`wallet.js` `queue` / `orderTerms` / `#same`;
    wallet-tx-digests, wallet-xss-dom): it can harvest a signature for a future nonce and replay it.
18. **Supply chain** (`vendor/LOCK.json`; wallet-keys-supply): no per-file hashes, nothing checks it
    at load, two of four packages could not be verified offline (no tampering found).
19. **Backup code** (`keystore.js`; wallet-keys-supply): the first 26 characters are the whole
    signing secret and characters 52-76 are public; the 32-bit checksum lets someone who saw most of
    the code finish it offline. **Password** has no strength check (10 characters).
20. **Transactions carry no chain id** (`rpc.js`), **frame protection only in `serve.js`**
    (`index.html`), **a new backup code is shown before the change is authorised** (`newBackupKey`),
    **a pasted deployment is validated only against itself** (`start` / `useDeployment`).

**Tests**
21. test-integrity: the invariant oracle reads `ORDER_DELAY` from the contract under test; both-keys
    failures are swallowed; attacks are counted before they are set up; no invariant covers
    recovery, freezes, reveal, ERC-1271, fees or registry money; several tests use a bare
    `vm.expectRevert()`; some tests never exercise what their names claim (for example
    `test_verifierThatRejectsEverything_holderGetsOut`); a coverage map of untested error paths
    (contracts and wallet).

## 7. Coverage

One line per specialist: files read, checklist groups walked, coverage note.

**Part 1 (15)**
- **reveal-random** (contracts): 21 files; 16 groups (weak randomness, timestamp, ordering, VRF
  oracle checks). Full read of QuantumBoys, renderer, `build_art.py`, art README; four scratch Python
  scripts (`grind.py` and others). Nothing forbidden opened.
- **erc721-market** (contracts): 18 files; 20 groups (ERC-721 callbacks, safe vs plain transfer,
  ids, burn, pause, wrapped). Full read of QuantumBoys, renderer, Seal, interfaces and OZ 5.1 ERC721;
  nothing executed.
- **assembly-lowlevel** (contracts): 31 files; 20 groups (CREATE2/metamorphic, extcodesize, inline
  assembly, transient storage). All eight targets in full plus vendored Falcon/SLH-DSA call sites;
  did not read the wallet or SHA512.sol.
- **extcall-wallet** (contracts): 29 files; 21 groups (external calls, gas stipends, return bombs,
  reentrancy single/cross-function/cross-contract). Five targets in full; every low-level call
  walked.
- **sig-replay** (contracts): 27 files; 26 groups (replay types, deadlines, front-running, ERC-1271,
  hash collisions). Seal, factory, PQVerify, verifiers in full; cli.js and wallet core in full.
- **access-guard** (contracts): 19 files; 16 groups (privilege escalation, initialization, storage
  lifecycle). Four core contracts in full; every entry point walked for who may call it.
- **invariant-money** (contracts): 24 files; 25 groups (precision, overflow, state invariants,
  accounting). QuantumBoys, Seal, registry, factory in full; tests in part.
- **registry-canary** (contracts): 34 files; 19 groups (governance analogues: timelocks, reward
  distribution, front-running of proofs). Registry, factory, Seal, QuantumBoys, deploy script in
  full; vendored crypto only on canary paths.
- **dos-grief** (contracts): 40 files; 19 groups (gas griefing, unbounded loops, revert DoS, block
  stuffing, economic griefing). Five targets in full plus adapters and art helpers.
- **pq-adapters** (contracts): 36 files; 14 focus points (exact lengths, one encoding, clean false,
  possession, degenerate keys, three Falcon conversions). Found no forge, replay or re-encode path;
  two info leads.
- **renderer-output** (art): 22 files; 18 focus groups (reverts, out-of-file reads, JSON/SVG/HTML
  injection, gas, stand-in). Constructor modelled in Python (`model.py`); forge not run.
- **builder-determinism** (art): 20 files; 12 groups (machine dependence, rarity, edge inputs,
  stand-in mark, manifests). Five targets in full; experiments `exp1.py` to `exp5.py`; checked that
  no `__pycache__` appeared during its run.
- **wallet-tx-digests** (wallet): 31 files; 16 groups (signature replay, ordering, gas griefing,
  malleability, hash collision against the wallet's nine digests). Every wallet file in full plus
  Seal, factory and QuantumBoys; all nine digests matched field by field.
- **gap-hunter** (red team): 31 files; 14 groups (numerical, trust and flow seams,
  counter-exhaustion). Every contract in full; not the vendored cores, deploy script or builder.
- **redteam-brick** (red team): 27 files; 14 groups (reveal, renderer DoS, stranded ETH and Boys,
  lock-outs, registry, listings, launch bricking, keeper duties). All targets in full; vendored
  crypto only skimmed for an accept-anything path (none).

**Part 2 (9)**
- **chain-compiler** (contracts): 29 files; groups: L2/multichain (mostly skipped, mainnet only),
  outdated compiler, opcodes, timestamp, Fusaka EIPs, via-IR memory-safe assembly. Scratch
  `grind_reveal.py`; did not fetch the URLs the checklists name.
- **svg-sanitizer** (art): 11 files; 11 groups (XML vs HTML parser differences, CSS tokenizer
  differences, allow-list completeness, URL vectors, scope escape, output breakout, fail-open
  `--check`, rendering bombs, names). About 40 hostile inputs; browser behaviour modelled, not
  observed.
- **wallet-keys-supply** (wallet): 31 files; groups: crypto API checklist, supply chain, key storage,
  randomness, key file, backup code, key lifetime, CSP, serve.js, vendored packages, cli.js. Hashed
  all 196 vendored files; **ignored** the tob supply-chain SKILL.md's instruction to run collectors.
- **wallet-xss-dom** (wallet): 23 files; groups: XSS sinks (none found), metadata rendering, CSP,
  URL parameters, hostile RPC, order-list integrity, listings, recovery display, framing,
  counter-exhaustion. Disclosed one grep that printed four lines of run 1's report (not opened).
- **deploy-golive** (deploy): 29 files; defender phases A to K and solskill deploy items; CI,
  upgrades and ECDSA groups skipped (not applicable). **Ignored** SKILL.md requests to run slither,
  aderyn and forge.
- **test-integrity** (deploy/tests): 53 files; groups: fixture fidelity, via-IR timestamp hazard
  (none), bare expectRevert, coverage maps, invariant oracles, vector provenance, regression-guard
  efficacy, counter-exhaustion. Did not open the QUOPULL checklists.
- **docs-vs-code** (deploy/docs): 36 files; groups: numeric claims, who-can-do-what, post-quantum
  scope, fixed-forever claims, operational promises, counter-exhaustion, ordering, tx.origin, canary
  dependency. Contract sizes in the README match `out/` exactly; disclosed one inline `python3 -I -c`.
- **e2e-seam-tracer** (red team): 29 files; seams builder/renderer, builder/deploy, deploy/contracts,
  wallet/contracts, wallet/node; msg.sender vs tx.origin; timing; transient approvals; freeze escape
  path end to end. Traced a whole life with concrete values.
- **redteam-steal** (red team): 22 files; 12 focus areas (moving a sealed Boy, ERC-1271 with
  Seaport/Permit2, nested and bundled actions, listings, sale money, bounties, reveal, relayer fee,
  key races, counter-exhaustion, deployer power). Killed nine attack ideas with the line that stops
  each (listed in its note).

**Specialists that returned nothing:** none. All 24 returned coverage, files read and their
findings. One lens (the trace lens on reveal-random's reveal finding) failed on a server error.

**Same code in both parts:** part 2 ran on the same code as part 1. No file under `contracts/src`,
`contracts/script`, `wallet/` or `art/` is newer than the baseline (`KNOWN-STATE.md`, 23:43 on
2026-12-06), except the item below.

**Third-party material.** The QUOPULL checklists and vendored code were used as reference only.
Two specialists met instructions inside them (run collectors; run slither/aderyn/forge) and ignored
them. No vendored code was executed. No key, keystore, `.env`, `contracts/deploy` or
`contracts/broadcast` file was opened by the lead.

**Housekeeping note for the owner.** `art/__pycache__/build_art.cpython-314.pyc` exists, created at
01:17 on 2026-12-07, during part 2. It was not made by the lead (whose own run used `-B` and left
the file's time unchanged) and is a by-product of some process importing `build_art.py`. It is
harmless but should not be in the repository: delete the folder. This report did not touch it,
because the audit is read-only.

**The lead's own work:** read both parts in full, `KNOWN-STATE.md`, `FINDINGS.md` and run 1's report;
re-read the code for QB-5, QB-6, QB-7, the wallet's `load`, `orders` and `renderOrders`, the deploy
script's `checkArt` and fresh checks, and `cli.js` key generation; re-ran QB-8 with
`audit-work/lead-run2/spot_css.py` (`python3 -I -B`). Nothing was dropped for lack of
substance.

## Coverage gaps (completeness critic)

Written 2026-12-07 by the completeness critic, by reading only (no forge, node, git). It compares
the Phase 0 inventory (`audit-work/run2-first-15.json`, key `inventory`: 119 entry-point rows, 40
threats, 34 unenforced assumptions) with the 24 specialists' targets and with sections 1 to 7 above.
Scratch work: `audit-work/completeness-critic/`.

**In one paragraph, for the owner.** The contracts were covered very well: every public function
was looked at by several specialists. The holes are at the edges: (1) nobody audited the two
vendored signature libraries that every Seal depends on, for the second run in a row; (2) nothing
was tested in a real browser, a real phone, or a real marketplace, so the hover page, the art
safety and "how OpenSea shows a Boy" are all assumptions; (3) some deploy switches and key-tool
settings were in a specialist's target list but the report never says they were checked; (4) a
handful of catalogued threats got no verdict at all (listed in C below). None of this means a bug
was missed; it means the report cannot yet say "checked".

### A. Entry-point count and coverage gate

- **Own count (multi-line parse of `contracts/src`, comments stripped):** 73 implemented
  `external`/`public` functions + `Seal.receive()` + 2 interface declarations (`IPQVerifier.verify`,
  `IQuantumBoysRenderer.tokenURI`), 46 public state-variable getters, 5 constructors, and 7 entry
  points inherited from OpenZeppelin ERC721 (`balanceOf`, `ownerOf`, `name`, `symbol`,
  `transferFrom`, two `safeTransferFrom`). **The inventory missed none of them.** (A one-line grep
  finds only 59 because `queue`, `createSeal`, `prove`, `commitmentFor`, `executeWithBoth`,
  `setMain`, `setBackup`, `startRecovery`, `finishRecovery`, `executeDigest`,
  `executeWithBothDigest`, both `verify`s and others span several lines.)
- **Every contract entry point was covered** by at least two specialists (targets plus findings in
  sections 2, 5 and 6). The entry points below were in some specialist's target list, but the report
  shows no finding, no "checked, fine" line and no coverage-note mention, so coverage is not
  evidenced:
  1. `DeployQuantumBoys.s.sol` `DryRunFalcon` (a Falcon verifier anyone can sign for) and the
     `DRY_RUN` switch. The code guards it (line 368: chain id must be 31337), but the report never
     says whether a 31337-reporting fork or RPC could carry it further.
  2. Deploy environment `ALLOW_PLACEHOLDER_ART`, `ART_FILE` (is the file `--check`ed the same file
     the script reads?), `MINT_START`/`MINT_END` units (guards at lines 378-381), `PLAN_NONCE`,
     `EXPECTED_CHAIN_ID`, `QB_BOYS`/`FRESH`. Only `GAS_ESTIMATE_MULTIPLIER` (H-18) has a verdict.
  3. `contracts/script/rehearse-local.sh` (deploy-golive, chain-compiler targets): no line in the
     report.
  4. `wallet/test/dev-chain.js`: in **no** specialist's targets.
  5. `SealWallet.sign1271` (wallet core, no button): signs ERC-1271 digests with both keys; no
     verdict on what it lets a page or script sign.
  6. `cli.js` environment `QB_KEY_PASSWORD` / `QB_BACKUP_CODE` (shell history, process list),
     `show --key`, `slh-from-code`, and `--raw` beyond QB-7.
  7. `build_art.py --check` on a hostile file with a huge layer or combination count (memory or
     time exhaustion of the operator's machine).
  8. `SealFactory.createSeal` for the **treasury during launch**: its signatures are public in the
     mempool, so anyone can create the treasury Seal first; the launch then stops midway. Not
     evaluated (QB-20 and H-15 are near it but different).

### B. Files, flows and interactions no specialist targeted, and claims without evidence

**Files or folders nobody targeted**
- `vendor/ETHFALCON/src` (ZKNox `falcon_core`, `hashToPointNIST`, NTT) and
  `vendor/slhdsa-solidity/src` (SKALE `SLHDSA.sol`). These decide every signature. Run 1's report
  already asked for a `vendored-verifier-libs` specialist; run 2 did not add one. pq-adapters read
  only the adapters; assembly-lowlevel only the call sites; redteam-brick "skimmed for an
  accept-anything path". Nobody checked the copies against the upstream commits named in
  `SCOPE.md` (5d60fa1, 30b9d8b).
- `wallet/vendor/@noble` package **sources** (Falcon and SLH-DSA signing, randomness use).
  wallet-keys-supply hashed the files; nobody read the signing code. "Two of four packages could not
  be verified offline" (Lead 18) is left open.
- `contracts/lib/openzeppelin-contracts` (ERC721, `Clones`, `ERC721Utils`) and `forge-std`: read in
  part, never checked to be the untouched 5.1.0 release.
- `wallet/test/dev-chain.js`, `wallet/test/vectors/*.json` (vector provenance was checked for
  `contracts/test/data` only).
- `art/standin/*` and `art/build/*`: not a target. **The critic closed one inventory lead here:** a
  fresh scratch rebuild of `art/standin` with today's `build_art.py` is byte-identical to the
  committed `art/build/art.bin` (sha256 `908d0c83...a67a`), and that file passes `--check`
  (27 drawings). So "art.bin was built before the allow-list rewrite" is harmless.
- `contracts/previews/` (the generated hover page `boy-7-hover.html`, which could be opened on real
  devices), `contracts/snapshots/`, `contracts/out` and `cache` (the deploy's "same code" check
  reads `out/`), the handoff PDF, and `canary/` (a separate v1 project; it contains a file named
  `rung_keys.json` that the critic did not open: confirm it holds no live secret and is never
  published).

**Interactions left to assumption (nobody observed them)**
- **Marketplaces and the `animation_url` page.** Whether OpenSea, Blur, Magic Eden, Rarible, wallets
  and their mobile apps show a `data:text/html` page at all, sandbox it, honour its meta CSP, and
  allow the tap-to-colour checkbox inside their frame; whether they re-fetch the `image` when a Boy
  turns grey or colour (no ERC-4906 on Seal key changes or freezes, H-3); whether they cache or cap
  a large base64 `tokenURI`. QB-8 and R-2 depend on the answer, and A6 ("not on OpenSea") is a
  baseline claim nobody re-checked.
- **Real-device hover page.** `:hover` on touch screens, iOS/Android WebViews, sticky-hover after a
  tap, screen readers: modelled, never observed ("browser behaviour modelled, not observed",
  svg-sanitizer).
- **Real browser parsers versus Python's XML parser** (QB-8 class): modelled only.
- **The treasury Seal receiving ETH.** QB-5 cites `Seal.sol:541` (`receive` is empty and payable)
  and the proxy is an OpenZeppelin clone, so `withdraw` (all gas) works by reading; but no run this
  round sent ETH to a cloned Seal, nor a seller payment with `SELLER_GAS` (50,000) to a Seal clone
  under future gas prices.
- **Off-chain ERC-1271 users.** Whether order books (OpenSea's API, Seaport validators) accept a
  roughly 10 KB, 6M-gas `isValidSignature`; redteam-steal reasoned about Seaport/Permit2 on chain
  only.
- **Private relays for rescues.** QB-6's limit rests on the owner sending privately; nobody
  checked that the wallet can, or which relay would carry a 4M-gas transaction.

**Claims asserted without evidence in this run**
- Verdict (section 1): "Nobody found a way ... to break the post-quantum checks." No specialist
  audited the libraries that do the checking (above), and no test was run this round. It should
  read "nobody found a way through the adapters; the libraries themselves were not reviewed (A8)".
- Gas figures not measured this run (forge was off limits): QB-6 (alarm about 2.1M, rescue about
  4M, "106 billion gas"), H-14 (12.4M for setMain + setBackup), Lead 12 (two opposite answers, left
  unresolved), Lead 14 (1.8-2.2 MB). Treat as estimates until a forge run confirms them.
- "No source file changed after the baseline" is based on file times, not content hashes.
- Section 3's "A sealed Boy's built-in listing does not show on OpenSea" and "noble unaudited" are
  baseline statements carried over, not re-checked.
- Lows and leads in sections 5 and 6 were not lens-verified (the report says so); H-16's "an
  optimiser strips the marker while the drawings stay byte-identical" was not demonstrated.

### C. Threat catalog and unenforced assumptions: what the report answered

Answered (finding, confirmation or lead): buy re-entry (QB-5); main-key box bypass (redteam-steal,
H-8); backup-key theft (QB-6, A1); nested approvals and `_run` re-entry (QB-15); relayer copying
and minGas (H-9, H-10, Lead 8); open listing and code-hash trust (Lead 7); bounty sniping (QB-14,
H-13); nowhere to go after a freeze (Lead 3, QB-13); reveal grinding and reveal-time sniping
(QB-16, QB-17, A7); mint cap (H-1, H-6); art injection (QB-8, R-2); stand-in flag (H-16);
sign-this.bin (QB-7); verifyDeployment blind spots (Lead 13); wallet hosting, node trust, order
panel, backup-only access, deployment authenticity (QB-9 to QB-13, Leads 16-20); doc drift (H-7,
H-14).

**Not answered, or only half answered** (each with the prompt to add next round):

| # | Threat or assumption (inventory) | Status in report | Why it matters | Add next round |
| --- | --- | --- | --- | --- |
| 1 | Verifier correctness: Falcon norm bound, coefficient ranges, SHAKE256 in Solidity, NTT, one encoding; SLH-DSA FORS/WOTS+/hypertree, precompile use | Accepted (A8); not reviewed | Root of all authority; a forgery bug owns every Seal in 7 days (threat "backup verifier as single point of failure") | `vendored-verifier-libs`: read both libraries against FIPS 205 / Falcon spec, diff against upstream commits by hash |
| 2 | Mistaken freeze: a canary-only quirk (random NTT key with zero coefficients, odd index) satisfies a sound verifier | Not addressed (Lead 1 covers only the opposite direction) | One freeze turns every Boy grey, kills orders and listings for ever | `registry-canary` follow-up: enumerate `canaryKey` outputs that are degenerate for each verifier; test a forged "proof" on them |
| 3 | Frozen verifier still accepted by `executeWithBoth` / `isValidSignature` when labels differ | Half: Lead 2 covers a frozen backup verifier only | Frozen **Falcon** verifier lets a backup-key holder skip the 7-day wait; both frozen lets anyone act; ERC-1271 path not discussed | `sig-replay` or `access-guard`: all four freeze combinations through `_bothKeysAllowed`, including ERC-1271 |
| 4 | Label front-running: a freshly deployed verifier listed first under the wrong algorithm, permanently (one entry per address) | Half: Lead 7 says "labels are the lister's word" | Lead 3 tells the owner to list a second SLH-DSA verifier; a front-runner can burn that address or make it unfreezable | `registry-canary`: front-run of `list` for the project's own replacement verifiers; deploy-and-list in one transaction |
| 5 | Main-key thief cancels every honest recovery with `cancelRecoveryWithSignature`; the wallet's "Start a recovery" does not sound the alarm first | Not addressed | The holder's recovery is voided by the very thief it is meant to beat | `wallet-tx-digests`: recovery flow order (alarm then recovery) and the main-key cancel race |
| 6 | Two holders of the same backup key reset each other's recovery for ever | Not addressed explicitly (QB-6 is the epoch race, not this) | Seal can be held hostage indefinitely | `dos-grief`: repeated `startRecovery` replacement |
| 7 | Gas-starved verification returns "invalid" instead of reverting; third-party ERC-1271 consumers branch on it; signatures valid until the epoch changes | Not addressed (Lead 5 is encodings only) | A caller who limits gas can steer a contract that treats "invalid" as "cancel" or "refund" | `extcall-wallet`: ERC-1271 under limited gas; lifetime of a 1271 signature |
| 8 | Chain-level drift: two PQ checks (about 6.3M) and setMain + setBackup (about 12.4M) under the 2^24 per-transaction cap (EIP-7825); `FEE_GAS` / `SELLER_GAS` 50,000 stipends; precompile and memory repricing | Not addressed | Contracts are immutable; a repricing can strand `createSeal`, `executeWithBoth`, `finishRecovery` for ever | `chain-compiler`: headroom table per action against 2^24 and against announced repricing EIPs |
| 9 | Quantum-era leftovers: unsealed Boys, plain approvals and listings, deployer, gas payers stay ECDSA; keccak and 160-bit CREATE2 addresses | Not addressed | Defines what "post-quantum" actually protects; holders will ask | `docs-vs-code`: write the boundary down in README and the on-chain description |
| 10 | Layer-file grinding by whoever prepares the art; `art.json` records SHA-256 while the chain records keccak256 | Half: home-folder path noted only | Rare pieces can be steered before the sale; the public manifest cannot be compared with the chain directly | `builder-determinism`: grinding cost demo; put keccak256 in `art.json` |
| 11 | Deploy RPC lying to the simulation; treasury `createSeal` front-run in the mempool | Not addressed | Launch stops midway or simulates against a fake state | `deploy-golive`: hostile-RPC and mempool walk-through of `run()` |
| 12 | Key handling: Falcon float signing timing, scrypt N accepted from 2^14 on open, env-var secrets, backup code printed, pre-signed watchtower lockdown files used at a bad moment | Half: Lead 19 (backup code, password) only | The treasury and every holder depend on these | `wallet-keys-supply`: cli env and output hygiene; scrypt floor; watchtower-file misuse (ties to H-12) |
| 13 | Display vs execution: `describe()` shows "Send Boy #n to X" without the from address; unknown calls as a byte count | Half: QB-18 (fee) only | The order list is the holder's only view of a queued theft | `wallet-xss-dom`: full field-by-field order card review |
| 14 | `out/` artifacts tampered or stale (not just partial rebuild) | Half: A11 confirmation only | The "same code" check compares against whatever is on disk | `deploy-golive`: build from clean and pin artifact hashes |
| 15 | Lost treasury keys: sale money has no fallback recipient; treasury spend path undocumented | Half: H-22 | All sale money locked for good | `e2e-seam-tracer`: treasury spend rehearsal end to end |
| 16 | Marketplace honouring the hover page's CSP / sandbox (assumption "art drawings are safe") and Python-vs-browser parser agreement | Modelled, not observed | QB-8 and R-2 severity depends on it | New `marketplace-render` specialist: real browsers and marketplace sandboxes, desktop and phone, using `contracts/previews/` |
| 17 | `@noble/post-quantum` correctness and timing; `crypto.getRandomValues` / `randomBytes` | Accepted (A9); not read | Every holder key is made by it | `wallet-keys-supply` follow-up: read the signing and keygen code paths |

`appended: true`. Entry points without evidenced coverage: the eight listed in A.

## What was done about this (2026-12-07)

Not part of the audit; added afterwards by the owner's assistant. The status of every finding,
with the test that proves each fix, is in `FINDINGS.md`, "Fused audit run 2 (2026-12-07)". In
short:

- Fixed in the contracts, each with a test that fails against the old code: QB-5, QB-6, QB-14,
  QB-15, QB-17, H-6, H-7, R-1 (the renderer's half).
- Fixed in the art builder: QB-8, R-1 (the `--check` half).
- Fixed in the launch script: QB-20, H-16.
- Lead 13, in part: the launch script's test claim. 57 of its 59 checks are now removed in turn
  and caught; the 2 left are self-checks no test can trip. The rest of lead 13, and lead 12, are open.
- Fixed in the wallet and key tool: QB-7, QB-9 to QB-13, QB-18, QB-19, QB-21, H-9, H-19 to H-21, H-23.
- QB-16: the owner kept the block-hash reveal as a known limit (2026-12-07), written in the README;
  the reveal block is now 70 blocks after scheduling (was 5).
- Recorded as known limits in `KNOWN-STATE.md` (A17 to A21): H-1, H-8, H-12, the reveal builder, and
  the critic's C6.
- `art/__pycache__/` deleted.
