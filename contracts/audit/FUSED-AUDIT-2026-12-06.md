Completeness: 0 unique (contract, function) in raw, 0 covered in final.

That line is true and it is the most important thing in this report. **The synthesis step received
nothing from the specialists**: no findings, no refuted findings, no low/info items, no leads, no
coverage notes and no marker counts. An audit that really ran with 24 specialists and found nothing
would still have handed over 24 coverage notes. So this is a failed hand-over, not a clean result.
Do not read this report as "24 specialists looked and found nothing".

What this report does contain: one real problem in the art builder, recovered from test files a
specialist left behind in the scratch folder and then re-checked by the lead against the code
(5 (file, function) pairs, all covered below: `build_art.py` `element`, `attrs`, `fix_refs`, `css`;
`QuantumBoysRenderer._page`).

# Quantum Boys: fused audit, 2026-12-06

## 1. Header

**Your to-dos, in order**

1. **Run the specialist stage again**, or find out where its output went. Until then, the
   contracts, the wallet, the deploy script and the tests have **not** been reviewed by this run.
   The only earlier evidence for them is `FINDINGS.md` and the Monte Carlo run
   (`montecarlo/RESULTS.md`).
2. **Before the real art is built, fix the art cleaner (QB-1, QB-2, QB-3) and add the safety line
   to the hover page (QB-4).** The art can never be changed after launch, so this cannot be fixed
   later. Nothing is at risk today: mainnet is not deployed and the stand-in art is clean.
3. Choose between the fix options under QB-1 and QB-4 (the recommendation is "both").

**Date:** 2026-12-06. **Mainnet:** not deployed.

**Scope asked for:** the whole of `/Users/user/Desktop/QB`: the contracts (`contracts/src`), the
art builder and renderer (`art/build_art.py`, `QuantumBoysRenderer.sol`, `ArtData.sol`), the
holder wallet (`wallet/`), the deploy script, tests and docs, and a red-team pass.

**Roster by track (planned):** 24 blind specialists in 5 tracks: contracts, art, wallet,
deploy/tests/docs, red team. **No specialist's name or output reached this step**, so the roster
cannot be listed and nobody can be credited or blamed. The scratch folder holds exactly one
specialist work directory, `audit-work/phase0-inventory/`, with eight hostile SVG test files and
the art files built from them, and no written note.

**Verify method (planned):** every medium-or-higher finding checked by three independent lenses
(code trace with a false-positive gate, exploit construction, baseline classification), kept at 2
of 3. **What actually happened:** there was nothing to verify. The findings below were checked by
the lead alone, in the same three ways: read the code line by line, build the attack with the real
`build_art.py` in a scratch folder, and compare against `KNOWN-STATE.md` and `FINDINGS.md`. One
honest limit: the last step of the attack happens in a web browser, and no browser was run here.
That step rests on how the HTML standard says browsers read a page (see QB-1), which is long
established, but it should be seen once on a real page during the test-network rehearsal.

**Verdict, in plain words.** This run cannot tell you whether Quantum Boys is ready for the
external audit, because the 24 reviewers' work never arrived. What the lead could establish alone
is narrower and solid: the art cleaner, the program that is supposed to strip anything dangerous
out of your layer files, can be walked past. A layer file with the wrong content would put a
running script, or a request to someone else's server, into the hover page of every dormant Boy
that uses that layer, for ever. It needs a bad file to get into your layer folder (from an artist,
a downloaded asset, a compromised design tool); your own clean files are fine. The fix is small and
must land before the real art is built. Everything else is "not examined", not "passed".

## 2. Net-new findings

All four sit in the art track. `FINDINGS.md` lists this as an open question, in its own words:
"The audit should try to get a script or an outside request through it." This is the answer: it
can be done.

Proof files (scratch, may be cleared by a reboot):
`/private/tmp/claude-501/s/141848613169/scratchpad/audit-work/lead-synth/repro/` (the lead's) and
`/private/tmp/claude-501/s/141848613169/scratchpad/audit-work/phase0-inventory/` (the specialist's).
Each test is a normal 4-layer, 5-piece collection in which one piece is replaced by the hostile
file. Run as `python3 -I art/build_art.py --src <folder> --out <folder>`.

### QB-1. The cleaner refuses a short list of element names and lets every other element through

- **Severity:** Medium (permanent once launched; needs a hostile layer file). **Track:** art.
- **Where:** `art/build_art.py:62` (the list), `:334-355` (`element`), check at `:338`.
- **Who fired:** the unnamed art specialist behind `phase0-inventory` (cases A, B, F, H); lead
  re-check.
- **What goes wrong.** An SVG file is made of named building blocks ("elements"): `rect`, `path`
  and so on. The cleaner keeps a list of nine forbidden names (`script`, `foreignObject`, `a`,
  `iframe`, `object`, `embed`, `audio`, `video`, `canvas`) and accepts any other name. Two holes:
  1. **Names that are not SVG at all pass**: `div`, `img`, `p`, `form`, `input`, `meta`.
  2. **The check is exact about capital letters**: `script` is refused, `Script` is not.

  In the still picture (`image`) these are harmless, because there the browser reads the art as
  strict SVG and ignores names it does not know. In the **hover page** (`animation_url`) they are
  not harmless. The renderer pastes the art straight into an HTML page
  (`QuantumBoysRenderer.sol:237-250`), and browsers read HTML by different rules: capital letters
  do not matter, and a `div`, `p` or `img` in the middle of an SVG drawing ends the drawing and
  becomes a live part of the web page (HTML standard, "rules for parsing tokens in foreign
  content"). After that, `<Script src=...>` is an ordinary web-page script.
- **Who loses what.** Whoever can get one file into the layer folder (an artist, a contractor, an
  asset pack, a design-tool plug-in) puts their own content into the hover page of every dormant
  Boy that uses that piece. The owner sees nothing: the previews look normal. Holders and buyers
  see it on the marketplace page of the Boy. Design invariant D9 ("an `animation_url` page (no
  script)") and D8 ("Nothing can change it") together mean it cannot be removed after launch.
- **Proof.** All of these are accepted and stored word for word:

  | Hostile piece | Stored drawing (from the built `art.bin`) |
  | --- | --- |
  | `<img src="https://example.invalid/pixel.png"/>` | `<g class="q0p0-"><img src="https://example.invalid/pixel.png"/></g>` |
  | `<div><Script src="data:text/javascript,document.title=1"><g/></Script></div>` | `<g class="q0p0-"><div><Script src="data:text/javascript,document.title=1"><g/></Script></div></g>` |
  | `<div><meta http-equiv="refresh" content="0;url=https://example.invalid/"/></div>` | stored unchanged (sends the page to another address) |
  | `<p><Iframe src="https://example.invalid/"><g/></Iframe></p>` | stored unchanged |
  | `<div><form action="https://example.invalid/"><input name="seed"/>...` | stored unchanged (a text box that posts to another site) |

  Controls that the cleaner **does** refuse, so the tests are sound: lower-case `<script>`,
  `ONLOAD="..."` in capitals, `<image href="https://...">`, `fill="url(https://...)"`.
- **Fix.**
  - **Option A (validate, in the builder):** turn the list around. Accept only a fixed list of SVG
    drawing elements, matched exactly (`g`, `defs`, `symbol`, `use`, `path`, `rect`, `circle`,
    `ellipse`, `line`, `polyline`, `polygon`, `text`, `tspan`, `textPath`, `image`,
    `linearGradient`, `radialGradient`, `stop`, `pattern`, `clipPath`, `mask`, `marker`, `filter`
    and the `fe...` filter parts, `style`) and refuse everything else with the file named.
    `Script`, `div`, `img` then fail because they are not on the list.
  - **Option B (allow and contain, in the renderer):** see QB-4. A one-line rule in the page that
    tells the browser to run no script and load nothing from outside, whatever the art holds.
  - **Recommended: both.** A is the real fix. B is the seat belt for anything A misses, and it is
    the only one of the two that is on chain and so visible to anyone checking the launch.

### QB-2. The cleaner checks three kinds of attribute and lets every other one through

- **Severity:** Medium (same chain as QB-1). **Track:** art.
- **Where:** `art/build_art.py:279-309` (`attrs`); the three checks are at `:290` (names starting
  with "on"), `:294` (`href`) and the `url(...)` check reached at `:305`.
- **Who fired:** the art specialist (cases B, D, F, H); lead re-check.
- **What goes wrong.** An attribute is a setting on an element, like `src="..."`. The cleaner
  looks at `href`, at event handlers (`onclick`, ...) and at `url(...)` inside values. It does not
  look at `src`, `srcset`, `action`, `content`, or at the animation settings `to`, `from`,
  `values`, `by`. So:
  - `src="https://..."` on anything passes (it is what makes QB-1's `img` and `Script` work).
  - An SVG animation can change a checked setting **after** the check:
    `<image href="data:image/png;base64,AAAA"><set attributeName="href" to="https://example.invalid/b.png"/></image>`
    is stored unchanged. The `href` is clean when the cleaner reads it, and the `set` swaps it
    for an outside address when the picture is shown. This one needs no HTML trick and no capital
    letters: every element in it is real SVG.
- **Who loses what.** Same people as QB-1. On its own this gives an outside request (the other
  server learns who looked at which Boy, and when) and a way to swap in an outside picture.
- **Proof.** Built and read back: the drawing holds
  `<set attributeName="href" to="https://example.invalid/b.png"/>` unchanged.
- **Fix.** Accept only a fixed list of attribute names per the SVG drawing elements kept in
  QB-1, and refuse the rest. For animation elements (`set`, `animate`, `animateTransform`,
  `animateMotion`): either refuse them outright (simplest; ask the owner whether the art needs
  movement), or allow them only when `attributeName` is not `href` and run `to`/`from`/`values`/`by`
  through the same checks as any other value.

**Chain: QB-1 + QB-2.** QB-1 lets a web-page element in; QB-2 lets it point somewhere. Together
they give a running script in the hover page (`<div><Script src=...>`), a silent redirect (`meta`
refresh), or a fake form. A script there runs inside the frame the marketplace gives the Boy. It
cannot reach into the marketplace's own page or a wallet directly, but it can draw a convincing
"connect your wallet to claim" screen on a page people trust, on a control ("hover or tap to see
the colours") that already asks them to tap. Marketplaces also delist collections whose pages load
outside code.

### QB-3. The "no outside files" check on `url(...)` can be written around

- **Severity:** Low (an outside request only, and it depends on the browser). **Track:** art.
- **Where:** `art/build_art.py:68` (the pattern), `:266-277` (`fix_refs`), used by `css` at `:329`.
- **Who fired:** the art specialist (cases C, E); lead re-check.
- **What goes wrong.** The check looks for the exact letters `url(`. CSS, the styling language,
  has other ways to say the same thing:
  - an escape: `u\72l(https://example.invalid/c.svg#p)` means `url(...)` to a browser but not to
    the pattern;
  - functions that take an address in quotes with no `url(` at all:
    `image-set("https://example.invalid/a.png" 1x)`.

  Both were stored unchanged.
- **Fix.** Refuse any CSS text or attribute value that contains a backslash, and refuse any value
  that contains `//` or a scheme (`http:`, `https:`, `data:` and so on), with the single exception
  of the `data:image/...` picture on an `image` element that is already allowed.

### QB-4. Nothing on chain backs up the "no script" promise of the hover page

- **Severity:** Low on its own; it is what turns QB-1 and QB-2 from "untidy" into "runs". **Track:**
  art / contracts.
- **Where:** `contracts/src/QuantumBoysRenderer.sol:237-250` (`_page`); comment at `:236`; the
  constructor's checks at `:60-135`.
- **Who fired:** lead only (found while tracing where QB-1 ends up).
- **What goes wrong.** The renderer's comment says "Plain HTML and CSS, no script", and
  `contracts/README.md:329` repeats it. That is true of the renderer's own text. But the page also
  contains the art, and the renderer's constructor checks the art file's layout only (sizes, names,
  the 512 combinations); it never looks inside the drawings. So the promise rests entirely on a
  Python program run once on somebody's laptop, and `KNOWN-STATE.md` itself notes that the deployer
  chooses which art file to launch with. Someone checking the launch from the chain alone cannot
  confirm the promise without reading every drawing.
- **Fix.**
  - **Option A (allow and contain):** add one line as the first thing in the page's `<head>`:
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'">`.
    It tells the browser: run no script, load nothing from outside, post no forms. It costs about
    170 bytes. It does not stop a `meta` refresh redirect, so QB-1 Option A is still needed.
    Note for the owner: this adds a line to the page, not to the art, so D9 ("adds nothing to the
    owner's art") still holds, but it is your call.
  - **Option B (validate before launch):** give `build_art.py` a `--check art.bin` mode that reads
    the finished file back and applies the QB-1/QB-2 lists to every stored drawing, and make the
    launch steps and `test/ArtBuild.t.sol` run it. Then a hand-made art file fails too.
  - **Recommended: both.**

## 3. Confirmations (already closed, accepted or designed)

No specialist confirmations were delivered. These are the baseline rows the lead's own reading
touched:

| Title | Classification | Baseline row |
| --- | --- | --- |
| Stand-in art cannot reach mainnet | Holds. The flag is set if **any** file carries the mark (`build_art.py:556`); the deploy script refuses it at `DeployQuantumBoys.s.sol:390-393` and again at `:512`. Tested: with the mark stripped from 27 of 28 stand-in files the build still said "STAND-IN ART". | A13 |
| "The SVG cleaning: the audit should try to get a script or an outside request through it" | Open question, now answered: yes (QB-1 to QB-3). Not a re-report. | `FINDINGS.md`, "Layered art", Open table |
| The owner's layer files are trusted to be the owner's | Stated trust assumption. QB-1 to QB-3 depend on it being broken (a hostile file in the folder). The cleaner exists to cover exactly that, which is why they are findings and not design. | `KNOWN-STATE.md`, "Trust assumptions" |
| The reveal can be biased by the proposer of the reveal block | Accepted. Not looked at in this run; the Monte Carlo run puts a number on it. | A7; `montecarlo/RESULTS.md` section 2 |

## 4. Refuted findings

None were delivered, so none were refuted. For the art cleaner, these attacks were tried by the
lead or the specialist and **failed**, which is the cleaner working:

| Tried | Result |
| --- | --- |
| Lower-case `<script>` | Refused ("has a <script> element") |
| Event handler in capitals, `ONLOAD="..."` (specialist case G) | Refused ("has a script attribute") |
| `<image href="https://...">` | Refused ("links to another file") |
| `fill="url(https://...)"` written plainly | Refused ("refers to another file") |
| An SVG inside an SVG through `href="data:image/svg+xml,..."` | Refused by the pattern at `build_art.py:65`, which allows only png, jpeg, gif and webp (by reading; not run) |

## 5. Low/info hardening list

1. **A layer's CSS can reach the layers after it** (`build_art.py:311-332`, `css`). The docstring
   says a layer's CSS "only reaches its own elements". A selector that starts with a sibling sign
   passes: `~ *{display:none}` is stored as `.q0p0- ~ *{display:none}` and hides every later layer
   of each Boy that uses the piece. Built and confirmed. Refuse selectors that contain `~` or `+`
   at the top level, or refuse `<style>` altogether and ask for presentation attributes.
2. **The cleaner's own test covers only the cases it already handles**
   (`art/test_build_art.py:144-158`). Add the QB-1 to QB-3 cases and item 1 as tests that must be
   refused, so a later change cannot reopen them.
3. **Docs say "no script" without the condition** (`QuantumBoysRenderer.sol:236`,
   `contracts/README.md:329`, `art/README.md:40`). True for clean files today; make it true for
   any file with QB-1 and QB-4, then leave the wording.
4. **Rehearsal step to add:** on the test network, open one dormant Boy's hover page on OpenSea
   with a deliberately marked test layer and confirm nothing runs. This also closes the open item
   A12 (hover page on real devices).

## 6. Leads for manual review (not scored)

1. **A clickable link through animation.** `<a>` is refused, but `<A>` is not (QB-1), and a
   `set` can give it an address after the check (QB-2). In the hover page that may make the whole
   Boy a link to another site, on a page that asks people to tap. Not built, not run in a browser.
2. **Where marketplaces show the still picture.** In an `<img>` the browser blocks outside requests
   from an SVG, so QB-2 and QB-3 are quiet there. A site that shows the picture in a frame or on its
   own tab does not block them. Which marketplaces do which was not checked.
3. **The stand-in mark is a comment in each file.** The flag clears only when every file loses the
   mark (tested: 27 of 28 was not enough). A tool that tidies a whole folder (strips SVG comments
   and PNG text chunks) could do that without changing a single pixel, which is the reopening
   condition written in A13. It takes a deliberate or very unlucky step; a guard against accident,
   not against intent.
4. **Nobody signs the art.** The treasury's signature covers the treasury Seal, not the art file
   (stated trust assumption). Once QB-4 Option B exists, whoever verifies the launch can run it
   against the art read back from the chain.
5. **Everything outside the art track.** `Seal.sol`, `SealFactory.sol`, `VerifierRegistry.sol`,
   `QuantumBoys.sol`, the two verifiers, the deploy script and the wallet were not examined in this
   run. This is the largest open item in the report.

## 7. Coverage

- **All 24 specialists: no coverage note received.** None can be marked "full".
- **Marker counts: none received.** It is not possible to say which specialists reported zero
  Inversion markers; treat all 24 as not having reported any.
- **Tracks with no evidence at all:** contracts, wallet, deploy/tests/docs, red team.
- **Art track:** one work directory with eight test cases (A to H) and seven built outputs; no
  written findings. Recovered and re-checked above.
- **Lead:** read `art/build_art.py` (all of the cleaner and the build), `QuantumBoysRenderer.sol`
  lines 60-260, the art parts of `DeployQuantumBoys.s.sol`, `art/test_build_art.py:95-170`,
  `KNOWN-STATE.md`, the "Layered art" part of `FINDINGS.md`, and `montecarlo/RESULTS.md`. Ran
  `python3 -I art/build_art.py` 13 times, writing only inside the lead's scratch folder. Did not
  run forge, node, git or a browser. Did not open any key, keystore, `.env`, `contracts/deploy/` or
  `contracts/broadcast/`.
- **Third-party material:** the checklists under `QUOPULL/.audit-cache` and the vendored code were
  not opened (only the checklist folder names were listed). No file read in this run asked the
  lead to run a command, fetch anything or change how it works.
- **Monte Carlo:** done separately; see `contracts/audit/montecarlo/RESULTS.md`. Its one practical
  point, repeated here because it is easy to miss: the box protects holders who look often or have
  something watching, and nothing in this repository watches a Seal or alerts a holder.

## Coverage gaps (completeness critic)

Written by the completeness critic, a separate read-only pass. It compares this report with the
Phase 0 inventory (125 entry points, 49 threats, 39 unenforced assumptions) and with the 24
specialists' target lists. It read this report, `KNOWN-STATE.md`, `montecarlo/RESULTS.md`, the
function lists of `contracts/src` (by grep) and the file listing of the repository. It ran no
forge, node, git or browser and opened no key file, `contracts/deploy/` or `contracts/broadcast/`.

**Your to-dos from this section**

1. **Treat this run as an art-cleaner review plus a Monte Carlo run, nothing more.** Of 125 entry
   points, 3 have evidence in this report. The other 122 were on some specialist's target list but
   no specialist output arrived, so they count as not covered.
2. **Run the specialist stage again and check that each of the 24 hands back a coverage note**
   before the synthesis step starts. A missing note should stop the run, not produce a report.
3. **Add the nine prompts listed under "Prompts to add next round".** These are surfaces that were
   on nobody's target list at all, so re-running the same 24 would still miss them.
4. **The checklist skill you asked for (QUOPULL) was not applied in any delivered output.** The
   lead says the checklists were not opened. Phase 0 used the class headings only. Next round each
   contracts specialist should state which checklist classes it walked.

### 1. Coverage gate: entry points

**Function count, re-derived by grep over `contracts/src`:** 73 declared external or public
entry points (QuantumBoys 16, Seal 31 plus `receive`, SealFactory 3, VerifierRegistry 12,
QuantumBoysRenderer 8, FalconVerifier 1, SlhDsaVerifier 1), 5 constructors, 47 public getters
(QuantumBoys 16, Seal 12, SealFactory 3, VerifierRegistry 6, renderer 6, verifiers 2 each), and 7
inherited OpenZeppelin functions on QuantumBoys (`transferFrom`, two `safeTransferFrom`,
`balanceOf`, `ownerOf`, `name`, `symbol`). **The inventory missed none of them.** No `fallback`
exists anywhere; the only `receive` is the Seal's. The two interface files declare 2 functions and
add no entry point.

**Covered with evidence in this report (3):**

| Entry point | Evidence | Limit |
| --- | --- | --- |
| Art builder, piece file `.svg` | QB-1, QB-2, QB-3, hardening item 1; built and read back | Browser step not run |
| Art builder, `--stand-in` and the stand-in flag | Section 3 row A13, lead 6.3 | Only the marker logic; `make_standin.py` not read |
| Renderer `page` / `tokenURI` (the hover page text) | QB-4 | Lines 60-260 read; assembly, chunk reads and gas not examined |

**Not covered (122).** Every one of these was on at least one specialist's target list, so the
plan was sound; the evidence is missing.

- **QuantumBoys (18 inventory rows):** constructor, `mint`, `withdraw`, `startReveal`, `reveal`,
  `list`, `cancelListing`, `buy`, `claimProceeds`, `approve`, `setApprovalForAll`, inherited
  `transferFrom` and `safeTransferFrom`, `getApproved` / `isApprovedForAll`, `isSealed` /
  `tokenURI`, `refreshMetadata`, `supportsInterface` and inherited views, public getters.
- **Seal (22 rows):** constructor, `initialize`, `queue`, `run`, `cancelOrder`, `lockdown`,
  `endLockdown`, `executeWithBoth`, `isValidSignature`, `setMain`, `setBackup`, `cancelRecovery`,
  `cancelRecoveryWithSignature`, `startRecovery`, `finishRecovery`, `receive`, the token-receiver
  hooks, the views, the eight digest views, the getters, the EIP-1167 clone.
- **SealFactory (3):** constructor, `createSeal`, views.
- **VerifierRegistry (7):** constructor, `list`, `fund`, `commit`, `prove`, `claim`, views.
- **Verifiers and PQVerify (3):** `FalconVerifier.verify`, `SlhDsaVerifier.verify`,
  `PQVerify.check` / `checkRaw` / `message`.
- **Renderer and art data (3):** constructor; `metadata`, `svg`, `comboOf`, `pieces`, `standIn`,
  `chunkCount` and getters; the art data contracts.
- **Deploy script (6) and its environment (13):** `plan`, `run` / `deploy`, `verifyDeployment`,
  the public helpers, `DryRunFalcon`, `rehearse-local.sh`, and every environment value
  (`EXPECTED_CHAIN_ID`, `DRY_RUN`, `DEPLOYER`, `PLAN_NONCE`, `MINT_START` / `MINT_END`, the four
  treasury key and signature paths, `QB_BOYS`, `ART_FILE`, `ALLOW_PLACEHOLDER_ART`,
  `GAS_ESTIMATE_MULTIPLIER`, `FRESH`, the files read and written).
- **Wallet page (28), wallet core (1), command-line tool (7), local server (1):** all of them,
  from page load and "Use these" through every Seal action, the alarm and recovery buttons, the
  pre-signed files, `sign1271`, the six `cli.js` commands and its options, and `serve.js`.
- **Art builder (9 of 11):** `--src`, `--out`, layer folder names, piece file `.png`, `rules.txt`,
  `unrevealed.svg` / `.png` (it goes through the same cleaner, so QB-1 to QB-3 very likely apply,
  but no case was built for it), ignored inputs, the three output files, `make_standin.py`.

**Partial evidence from outside this report (not a specialist review):** the Monte Carlo run
exercised `mint`, sealing, `list` / `buy`, `withdraw`, `queue`, `run` and `lockdown` a million
times and five properties held. By its own note it used stand-in verifiers and did **not** cover
recovery, freezing a verifier, `executeWithBoth` with real signatures, ERC-1271, `setMain` /
`setBackup`, or reentrancy from a hostile receiver. Random actions find broken bookkeeping; they do
not find an attack that needs a chosen sequence.

### 2. Files, flows and interactions nobody targeted

These were on **no** specialist's target list. Re-running the same roster leaves them open.

| Surface | Why it matters | Add next round |
| --- | --- | --- |
| `vendor/ETHFALCON` (ZKNox `falcon_core`, `hashToPointNIST`) and `vendor/slhdsa-solidity` (SKALE) | These two libraries decide every signature. `FalconVerifier` checks two lengths and hands over the rest. The `pq-adapters` specialist had the two thin adapters only. Accepted as A8 "for the external audit", but nothing here checks that the vendored copies equal upstream at the named commits (5d60fa1, 30b9d8b), and any accept-on-garbage path freezes a sound verifier for ever through `prove`. | `vendored-verifier-libs`: read both libraries as text against FIPS 205 and the Falcon specification; coefficient ranges, norm bound, one encoding per signature, odd message lengths, precompile failure; diff against upstream by hash if a pinned copy is available offline. |
| `wallet/vendor/@noble` (hashes, post-quantum, ciphers, curves; about 200 files) | Only `LOCK.json` was targeted. The page loads these files with no integrity hash; `curves` and most of `ciphers` look unused, so they are attack surface for nothing. | `noble-vendor-integrity`: which files the import map really loads, per-file hashes against the published packages, remove what is unused. |
| `contracts/lib/openzeppelin-contracts` 5.1.0 | QuantumBoys overrides `_isAuthorized`, `_update`, `approve`, `setApprovalForAll`. Whether every inherited path (`_safeTransfer`, `_checkAuthorized`, `_approve` with the event flag, `_setApprovalForAll`) goes through the overrides depends on that exact library version. Also `Clones` against the hard-coded EIP-1167 bytes in `wallet/core/seal.js` and the deploy script. | `oz-override-paths`: trace every ERC721 5.1.0 internal call site that reads or writes an approval and show it reaches the override. |
| `wallet/test/dev-chain.js`, `wallet/test/vectors/*.json`, `contracts/test/data/*.json` (the known-answer vectors), `contracts/test/mocks/MockPQVerifier.sol` | The launch checks and the tests take these vectors as proof that the real verifiers work. If a vector file is wrong or was produced by the code under test, the proof is circular. The mock verifier is what the invariant and Monte Carlo suites actually sign with. | `vector-provenance`: where each vector came from (NIST, ACVP, OpenSSL), whether any was generated by this repository's own code, and what the mock accepts that the real verifiers refuse. |
| `canary/` (a separate contract, `QuantumBoysCanary.sol`, with `rung_keys.json`, `nums_ladder.py`, its own deploy script) | Not deployed by this launch and not read by Phase 0 or anyone else. Someone should confirm that in one line: is it dead code, a future product, or something the README promises? `rung_keys.json` was not opened. | `canary-scope`: read `canary/README.md` and `contracts/README.md` and state whether any launch promise depends on it. |
| `contracts/audit/pocs`, `contracts/audit/invariants`, `contracts/audit/mutation-killers`, `v1-draft`, `v2-review` | Many file names there describe an older design (governor, key-change without epoch). If they no longer compile or run against the current code, earlier "closed" rows in `FINDINGS.md` have no living test behind them. | `regression-liveness`: for each closed row in `FINDINGS.md`, name the test in `contracts/test` that would fail if it reopened. |
| `contracts/previews`, `contracts/snapshots`, `art/__pycache__`, `art/layers/README.txt`, `art/standin/*`, the handoff PDF and eight screenshots at the top of the folder | Mostly housekeeping. Two real points: a stale `.pyc` is ignored by `python3 -I` only if the source is newer, and the screenshots and PDF should be looked at once for anything private before the folder is shared with an external auditor. | Fold into `builder-determinism` and `docs-vs-code`. |
| **Marketplace behaviour** (OpenSea, Blur, Magic Eden, wallets that show NFTs) | Three things rest on assumption: (a) whether the `animation_url` page is shown in a sandboxed frame, and with which permissions; (b) whether a site caches the picture, so a Boy stays grey or coloured after it changes state, and whether anyone calls `refreshMetadata` after a verifier freeze; (c) what a marketplace does with `Approval` events for approvals that vanish at the end of the action. A12 and A6 accept parts of this, none of it was looked at. | `marketplace-integration`: read the published metadata and frame rules of the main marketplaces from documentation supplied offline, and write the test-network rehearsal steps for (a), (b), (c). |
| **Real-device behaviour of the hover page** | The page relies on `:hover`, a hidden checkbox and a `label`. On phones, in in-app browsers and inside a sandboxed frame without `allow-forms` or with pointer events blocked, the tap may do nothing and the Boy stays grey. Open as A12. | Same prompt as above; needs a browser, so a human or a browser-enabled stage. |
| **The treasury Seal receiving ETH** | `withdraw` forwards all gas to an EIP-1167 clone whose `receive` is empty, so it should work, but nobody traced it: gas of the proxy hop, behaviour if the treasury Seal is locked down or its verifier frozen (it should still receive), and that there is no other destination if both treasury keys are lost. | Add to `invariant-money` as an explicit question. |
| **Liveness services that do not exist** | The Monte Carlo result says a holder who looks weekly loses to a main-key thief about 64 to 70% of the time with nothing watching. No watchtower, alert service, order runner or reveal bot is in the repository; the README tells people to run one. | `offchain-liveness`: specify the minimum watcher and what the wallet should tell a holder who has none. This is a product decision for the owner as much as an audit item. |
| **Gas schedule drift** | Every Seal action needs 2M to 6.3M gas in one transaction; `evm_version` is prague while the rehearsal runs on osaka. `chain-compiler` had the files, but no result arrived. | Keep in `chain-compiler`; ask for a table of each action's gas against the 2^24 cap. |

**Claims in this report stated without evidence**

1. "A script there ... cannot reach into the marketplace's own page or a wallet directly"
   (QB-1/QB-2 chain). True only if the marketplace shows the page in a sandboxed frame on another
   origin. Not checked for any marketplace.
2. "Marketplaces also delist collections whose pages load outside code." No source given.
3. The whole last step of QB-1 (an HTML parser leaves SVG mode on `div`, `p`, `img`, and treats
   `Script` as `script`). The report says so itself: it rests on the HTML standard, no browser
   was run. Likely right, but the severity "Medium" depends on it.
4. QB-2's `<set attributeName="href">` swapping an image address after the check. Stored
   unchanged is proven; that browsers still honour an animated `href` on `image` (several have
   restricted this), and that it works inside an `<img>`, is not.
5. QB-4's suggested safety line. That a `<meta>` Content-Security-Policy is honoured in a page
   delivered as a `data:` address inside a marketplace frame, that it "costs about 170 bytes",
   and that it "does not stop a meta refresh" are stated, not tested. Adding it also changes the
   renderer, so the gas and size checks of the deploy script need re-running.
6. "The stand-in art is clean" and "your own clean files are fine". The stand-in files were
   generated by `make_standin.py`, which nobody read.
7. Section 4, last row: the nested `data:image/svg+xml` case is "by reading; not run".
8. Line references were spot-checked here and hold for `build_art.py:62`, `:334-338` and the
   renderer's `_page` comment and body (now at lines 236-251).
9. The header line "0 unique (contract, function) in raw, 0 covered in final" against "5 pairs
   covered" a few lines later: both are in the report; the second is the lead's own work, not
   specialist output. Fine, but a reader skimming the first line will misread it either way.

### 3. Threat catalog: addressed or not

**Addressed (4 of 49):**

- *Renderer / injection* (drawings in both an SVG picture and an HTML page): QB-1, QB-4.
- *Art builder / cleaner*: QB-1, QB-2, QB-3, hardening item 1. Browser confirmation outstanding.
- *QuantumBoys / reveal*: not reviewed by this run, but the Monte Carlo run measured it (fair
  shifts, no advantage from which ids you hold, 9.5% to 63% for whoever can choose among 5 to 50
  blocks). The "relative positions of rare Boys are known before minting" point is answered there
  too (correlation 0.04). The claim that the `startReveal` caller choosing the block gives no
  extra edge is not examined.
- *Art builder / other*, in part: the stand-in marker (tested) and weight skew (Monte Carlo
  section 3). PNG metadata going on chain, deep-nesting crashes and cross-machine determinism are
  not addressed.

**Partly touched, not resolved (3):**

- *Seal / recovery* orderings: Monte Carlo section 4 models the race under assumed holder
  behaviour; no code review of clock restarts or recovery onto an attacker-listed verifier.
- *Art / provenance* (`art.json` sha256 against the on-chain keccak256, default `--out`
  overwriting the deploy folder): lead 6.4 mentions that nobody signs the art; the hash mismatch
  and the overwrite are not addressed.
- *Docs versus code*: hardening item 3 covers the "no script" wording only. The renderer header
  comment about a glowing frame and the README's "main key is Falcon at creation" are not
  addressed.

**Not addressed (42).** Each needs the named specialist to deliver next round.

| Threat (short) | Specialist that owns it |
| --- | --- |
| Signatures: replay across chain, Seal, purpose, nonce, epoch; possession digest without purpose | sig-replay |
| Signatures: shared nonce between `queue` and `executeWithBoth`; unqueued order stays valid | sig-replay |
| Signatures: fail-closed `PQVerify.checkRaw`, gas starvation, return-data bombs | assembly-lowlevel, extcall-wallet |
| Box: order runs early, twice, after cancel, during lockdown, with frozen verifier | invariant-money, gap-hunter |
| Box: deadline before `readyAt` burns the nonce; relayer not re-checked at `run` | dos-grief |
| Box: relayer fee front-run, `FeeFailed`, 50,000 gas payee | extcall-wallet |
| Box: gas floor and swallowed inner failures; wallet signs `minGas` 0 | dos-grief, wallet-tx-digests |
| Box: main key alone can replace the backup key after 3 days | access-guard (confirm it is intended; D2 does not say so) |
| Reentrancy: nested actions, `runs` not restored, approval outliving its action | extcall-wallet, redteam-steal |
| Standing approvals on other tokens survive lockdown and recovery | redteam-steal |
| Lockdown: repeated `lockdown` raises the epoch and front-runs both-keys rescues | redteam-brick |
| Lockdown: frozen SLH-DSA verifier dissolves every lockdown at once | registry-canary, redteam-brick |
| Recovery: stuck states for the honest holder | redteam-brick |
| Same-algorithm rule: self-declared labels, main and backup the same key | registry-canary, access-guard |
| ERC-1271: no nonce, no lockdown check, gas inside third-party calls, Permit2 and Seaport | sig-replay, erc721-market |
| Factory: front-run `createSeal`, creation on frozen launch verifiers, double initialise | access-guard |
| Custody: Boy leaving a Seal without its action; approvals from before the Seal existed | erc721-market, redteam-steal |
| Listings: die on transfer, expiry, epoch change; dust-price listing by a thief | erc721-market |
| Money: `buy` callback before payment, `proceedsOwed`, forced ETH | invariant-money |
| Mint: `tx.origin` cap, shared bundlers, many Seals, reentrancy through `_safeMint` | erc721-market |
| Standards: `Approval` events for transient approvals; ERC-4906 after a freeze | erc721-market, plus new marketplace-integration |
| Registry: canary keys nobody can sign for; grinding the index for a weak key | registry-canary, pq-adapters |
| Registry: freezing a sound verifier through an accept-on-garbage path | pq-adapters, plus new vendored-verifier-libs |
| Registry: commit-reveal theft by a block builder, bounty accounting, `claim` reentrancy | registry-canary |
| Registry: incentives with empty bounties; key-specific breaks | accepted as A2 and A3; nobody re-checked the reasoning |
| Registry: first-come listing, wrong label squatting, proxies, 30-day boundary | registry-canary |
| Verifiers: lengths only in the adapter, conformance of the vendored libraries | pq-adapters, plus new vendored-verifier-libs |
| Compiler: solc 0.8.36 `via_ir`, "memory-safe" assembly, prague against osaka | chain-compiler, assembly-lowlevel |
| Liveness: every action 2M to 6.3M gas; alarm priced out | dos-grief, chain-compiler |
| Renderer constructor: offsets, overlaps, chunk boundaries, `tokenURI` gas for the biggest Boy | renderer-output, assembly-lowlevel |
| Deploy: treasury keys sign 61 opaque bytes; a tampered plan presents another digest | deploy-golive |
| Deploy: `_sameCode` masks immutables; extra launch verifiers invisible to the re-check | deploy-golive, registry-canary |
| Deploy: wrong or missing environment values | deploy-golive |
| Deploy: nonce race, resume after partial run, sale opening before the re-check | deploy-golive |
| Wallet: trust root pasted by the user; localStorage shared with the origin | wallet-keys-supply, wallet-xss-dom |
| Wallet: a lying node hides orders, misreports nonce, epoch, time | wallet-tx-digests |
| Wallet: "Both keys, now" is the highlighted button; both keys in one page | wallet-keys-supply |
| Wallet: no way to sound the alarm or start a recovery with the backup code alone | wallet-tx-digests (needs confirmation; if true it is a finding against the recovery promise) |
| Wallet: what you see is what you sign; lower-cased addresses; stale buy price | wallet-tx-digests |
| Wallet: pre-signed alarm and cancel files as bearer instruments | wallet-keys-supply |
| Wallet: supply chain, CSP as a meta tag, no per-file hashes | wallet-keys-supply, plus new noble-vendor-integrity |
| Wallet command-line tool: `--raw`, secrets in the environment, backup key printed | wallet-keys-supply, deploy-golive |

### 4. Unenforced assumptions: addressed or not

**Addressed (2 of 39):** "the renderer trusts the drawings inside `art.bin`" (QB-4) and "the
stand-in refusal rests on a marker inside the files" (section 3 row A13, lead 6.3).

**Partly (5):** the art source files are the owner's own clean files (QB-1 to QB-3 for SVG; PNG
metadata not); the reveal block hash is unbiased (Monte Carlo, accepted A7); someone calls
`reveal` within 256 blocks (Monte Carlo notes the re-roll; no bot exists); holders watch their
Seal at least every 3 days (Monte Carlo section 4 puts numbers on it; nothing watches); the art
build gives the same bytes on every machine (Monte Carlo shows same seed, same result on one
machine only).

**Not addressed (32):** verifier codehash pins behaviour; the algorithm label is true; the
adapters rely on the vendored libraries; vendored code equals upstream; QuantumBoys trusts
`isSeal` and the Seal's views; treasury Seal can receive ETH for ever and its keys are never lost;
ERC-1271 consumers bring their own nonce and gas; the gas schedule keeps two checks inside one
transaction; a Seal is created before anything is sent to it (accepted A5, not re-checked); box
order deadline, relayer and gas floor are set sensibly; someone runs a ready order; the backup key
is kept apart; a both-keys rescue is mined before the epoch is raised again; a breaker proves
rather than uses (A2, A3); the first valid `prove` belongs to the discoverer; a new verifier is
deployed and listed in one transaction; nothing is sent between `plan` and `run`; the treasury
signers trust `sign-this.bin`; `out/` is a clean build; the deployer ran the unmodified script;
the known-answer vectors are genuine; mint dates, chain id, `ALLOW_PLACEHOLDER_ART` and `FRESH`
are set correctly; the wallet page is served unmodified from an origin with nothing else on it;
`config.js` is filled in after launch; the node is honest; the holder keeps the key file,
password and backup code; pre-signed files are re-made after every epoch change; the browser and
the noble packages are sound (A9); `art.json` describes the deployed file; one account is one
buyer; relayers and watchtowers exist; a Seal never signs a standing approval by mistake; the
hard-coded EIP-1167 bytes match OpenZeppelin 5.1.0.

### 5. Prompts to add next round

Nine new specialists, in order of how much rests on them:

1. `vendored-verifier-libs` (contracts): the ZKNox and SKALE libraries themselves.
2. `oz-override-paths` (contracts): OpenZeppelin 5.1.0 internals against the QuantumBoys overrides.
3. `marketplace-integration` (art, wallet): frame sandboxing, picture caching, transient-approval
   events, ERC-4906 after a freeze, real-device hover. Needs a browser-enabled or human step.
4. `backup-code-only-recovery` (wallet): can a holder with only the paper code sound the alarm and
   start a recovery from the page. One question, high consequence.
5. `noble-vendor-integrity` (wallet): per-file hashes, unused packages, what the import map loads.
6. `vector-provenance` (deploy): origin of every known-answer vector and what the mock verifier
   accepts.
7. `offchain-liveness` (red team): the watcher, runner and reveal bot the design assumes.
8. `regression-liveness` (deploy): a living test behind every closed row of `FINDINGS.md`.
9. `canary-scope` (docs): one paragraph on whether `canary/` matters to this launch.

And three changes to the process: each specialist must return a coverage note or the run stops;
the Monte Carlo suite should add recovery, verifier freezing and a hostile receiver before its
"0 worked" figure is quoted as covering custody; and the checklist classes used should be named in
each note.

## What was done about this (added the same day, after the report)

- **QB-1, QB-2, QB-3 and hardening item 1: fixed in `art/build_art.py`.** The cleaner now accepts
  only listed elements, settings, CSS functions and simple CSS selectors, and refuses the rest by
  name. Option A of QB-1, the allow-list of QB-2 with animations refused outright, and the rule of
  QB-3 (plus comments inside values, and a function allow-list rather than a search for `url(`).
- **QB-4: both options done.** The hover page starts with the Content-Security-Policy line
  (`QuantumBoysRenderer._page`), and `python3 -I art/build_art.py --check ART_FILE` checks any
  finished art file; the rehearsal script and the launch steps run it.
- **The browser step this report could not run was run.** A script planted in a copy of the hover
  page ran without the policy line and did not run with it; the real page still works.
- **Hardening item 2: done.** `art/test_build_art.py` has the QB cases and the hand-made-file
  cases (30 tests), each confirmed to fail against the cleaner as it was.
- **Not done: the 24-specialist review.** See `FINDINGS.md`, "Fused audit attempt and Monte Carlo".
