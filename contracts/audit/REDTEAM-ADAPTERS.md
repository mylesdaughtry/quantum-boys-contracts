# Quantum Boys: focused review of the crypto adapters

**Date:** 2026-12-08 · **Branch:** `claude/seal-redteam-64b805` · companion to `REDTEAM-FORK.md`.

Scope: the project's own code that sits **between** the Seal and the vendored post-quantum libraries
— `src/seal/PQVerify.sol`, `src/verifiers/FalconVerifier.sol`, `src/verifiers/SlhDsaVerifier.sol` —
plus how it drives the vendored verification cores. This is the layer my fork red-team used mock
verifiers for, so it needed a separate read. The vendored **cores** themselves (ZKNox ETHFALCON
lattice/NTT/SHAKE math, SKALE FORS/WOTS+/hypertree) remain for a professional cryptography audit
(KNOWN-STATE A8); this review checks the adapters are wiring them correctly and fail closed.

**Result: no new finding.** The adapters are careful and the encodings are single-valued. Notes and
things for the external audit to confirm are below.

## PQVerify (the dispatch)

- `checkRaw` does a `staticcall` (no state change possible), and counts the result valid **only** if
  the call succeeded, returned **exactly 32 bytes**, and that word equals `1`. A revert, OOG, an
  address with no code, or short/long/odd return data all read as "not valid", and return data is
  never copied past 32 bytes (no return-bomb). Fail-closed is correct.
- `check` prepends the domain prefix `"QuantumBoys/v2 signed digest:"` before the 32-byte digest, so
  a Seal signature can never collide with a raw-hash signature from another app. The registry's
  `checkRaw` (canary proofs) deliberately omits the prefix — correct, since a canary proof is "any
  message", and the canary keys are not real keys.

## FalconVerifier (Falcon-512, ZKNox ETHFALCON)

- Fixed lengths enforced: `publicKey` 1024, `signature` 1064 (40-byte salt + 1024-byte s2). Any other
  length → `false`.
- **Uses `hashToPointNIST`** (SHAKE256 over `salt ‖ message`, FIPS 206 / Falcon round 3). The full
  message is absorbed — no truncation — so the message is fully bound. The 61-byte `PREFIX ‖ digest`
  a Seal signs is hashed whole.
  - ⚠️ **For the audit:** the *same vendored file* (`ZKNOX_HashToPoint.sol`) also defines
    `hashToPointEVM` (non-NIST keccak-CTR) and `hashToPointTETRATION` (marked PROOF-OF-CONCEPT, with a
    named vulnerability CVETH-2025-080203). The adapter hardcodes the NIST one and neither other is
    reachable from Quantum Boys — but any future verifier must not wire the others in.
- **Range checks / malleability:** the adapter does not range-check itself; it relies on
  `falcon_core`, which **does**: `falcon_checkCompactRange(ntth)` rejects a public key with any
  coefficient ≥ q, and `falcon_normalize` rejects an s2 with any coefficient ≥ q
  (`outOfRange`). So each key and each signature has exactly one accepted encoding — an s2 coefficient
  shifted by q is refused. This matches `FalconVerifier.t.sol`'s malleability case and closes the
  obvious signature-malleability lever. The L2-norm bound (`sigBound = 34034726`) is the standard
  Falcon-512 β², and the verification equation (s1 = c − s2·h mod q, check ‖s1‖²+‖s2‖² ≤ β²) is the
  correct one.
- Evidence of correctness: all **100 official NIST Falcon-512 round-3 vectors** verify through the
  adapter, and every single-bit mutation (message, salt, s2, key) is rejected
  (`test_all100NistVectors`), with clean-`false` on malformed input and a pure-bytecode check (no
  storage/env/call opcodes).

## SlhDsaVerifier (SLH-DSA-SHA2-128s, SKALE slhdsa-solidity)

- Fixed lengths enforced: `publicKey` 32 (= PK.seed ‖ PK.root), `signature` 7856. The library
  `verifyInternal` re-checks the same lengths, so it is double-gated.
- **Pure SLH-DSA, empty context:** `verify` → `verifyWithContext(…, "", …)` builds
  `M′ = 0x00 ‖ 0x00 ‖ message` (FIPS 205 Algorithm 24), which is exactly what OpenSSL
  `pkeyutl -sign -rawin` and @noble produce by default. The full message is bound inside `H_msg`.
- Parameter set 0 resolves to SHA2-128s `Params(n=16, …, sigLen=7856)` — matching the adapter's
  constants; an unknown set → `false`. The acceptance check compares the recomputed hypertree root
  against `PK.root`. Faithful FIPS 205.
- Evidence of correctness: NIST ACVP vectors and fresh OpenSSL signatures pass, with tampering
  rejected (`SlhDsaVerifier.t.sol`, `SlhDsaEndToEnd.t.sol`); the documented execution trace shows its
  only external calls are `STATICCALL`s to the SHA-256 precompile (`0x02`).

## Residuals / for the external cryptography audit (unchanged from A8)

1. The vendored **cores** are large and unaudited by their authors. Vector tests (NIST KAT, ACVP,
   OpenSSL) are strong evidence but not a proof of implementation correctness across all inputs; the
   lattice/NTT/SHAKE (Falcon) and FORS/WOTS+/hypertree (SLH-DSA) internals still need a cryptographer.
2. SKALE's halmos proofs (`vendor/slhdsa-solidity/PROOF.md`) were run under solc **0.8.37**; this
   project compiles the library with **0.8.36**, so here only the tests cover the actual bytecode.
3. The canary-freeze backstop catches only forgeries that work on a uniformly-random key with no
   prior signature (OA-1/A2). A break that needs a real key or a published signature to start from
   (message-binding gaps, nonce/secret reuse, NTRU key recovery) would work on holders' keys but
   could not be frozen — the defence there is the box wait + the backup-key alarm, on a *different*
   algorithm. Because the main and backup keys are different families (lattice vs hash), forging an
   instant `executeWithBoth` requires breaking **both**.
4. Falcon signing in the wallet makes no side-channel claim (A9): key custody / the signing machine
   is the realistic weak point, not the on-chain verification.
