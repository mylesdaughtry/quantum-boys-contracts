# What is proven, and what is not

`src/SLHDSA.sol` is an optimised verifier: 32-byte addresses packed into words, n-byte values
left-aligned in words, a SHA-512 state resumed after the PK.seed block. `test/proof/SLHDSASpec.sol`
is the opposite, a deliberately naive transcription of FIPS 205 with byte strings everywhere and
each function numbered after the algorithm it copies. `test/proof/SLHDSAEquivalence.t.sol` proves
the two equal with [halmos](https://github.com/a16z/halmos) 0.3.3, **for every value of every
argument**, not for samples:

```
halmos --match-contract SLHDSAEquivalence --loop 200 --solver-timeout-assertion 0
```

CI runs it on every push and fails on any check that does not pass. Halmos 0.3.3 needs a
one-line fix to its SHA-256 model (it sizes the input in bytes where bits are required); the
workflow applies it and verifies it took.

## Proven for all inputs (23 checks)

| FIPS 205 | What is proven equal to the transcription |
|---|---|
| §4.2–4.3, Table 1 | Every ADRS member function: `setLayerAddress`, `setTreeAddress`, `setTypeAndClear`, `setKeyPairAddress`, `setChainAddress` = `setTreeHeight`, `setHashAddress` = `setTreeIndex`, `getKeyPairAddress`, `getTreeIndex` (any ADRS, any value) |
| §11.2 | The 22-byte compressed address ADRSc |
| Algorithm 4 | `base_2b` at every position FORS reads, for each (a, k) of the six SHA2 sets |
| Algorithm 8 lines 1–7 | All 2n + 3 WOTS+ digits, message and checksum, for n = 16, 24, 32 |
| Algorithm 20 lines 7–11 | `idx_tree` and `idx_leaf` from the digest, for each of the six sets |
| §11.2.1 | F for n = 16: the exact bytes hashed by SHA-256, and the truncation |

## Not proven, and how it is covered instead

- **The composition.** That FORS, WOTS+, the XMSS climbs and the hypertree loop are wired
  together as Algorithms 17, 8, 11, 13 and 20 say is argued from the code (each function names
  the algorithm and line it implements), not proven. Symbolic execution of a whole verification
  (thousands of hash calls) is far beyond the tool.
- **SHA-512.** `src/SHA512.sol` is tested against Python's `hashlib` at every padding boundary,
  not proven. Its loop over 80 rounds is out of reach of the solver.
- **H, T and H_msg.** These are tested, not proven: H and T for n = 16 reuse F's byte layout,
  and every SHA-512 path rides the tested SHA-512.
- **End to end,** everything above is pinned by vectors: all passing and failing NIST ACVP cases
  (pure and internal interfaces) for the six SHA2 sets, and deterministic signatures from an
  independent Python implementation, with single-byte tampering and wrong contexts rejected.

## Assumptions

- The EVM's SHA-256 precompile computes SHA-256. Halmos models it as an uninterpreted function,
  so the F proof shows the *input* bytes are right, which is all the code controls.
- The halmos and solver versions are correct. The proofs fix `solc 0.8.37`, `via_ir` and 200
  optimizer runs (`foundry.toml`), so they cover the bytecode those settings produce.
