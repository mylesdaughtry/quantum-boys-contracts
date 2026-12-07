# slhdsa-solidity

FIPS 205 SLH-DSA (SPHINCS+) signature verification in Solidity, for the six SHA2 parameter sets.

SLH-DSA is the NIST-standardised stateless hash-based signature scheme. Its security rests only
on the hash function, which makes it the most conservative post-quantum choice: a fallback if
lattice schemes such as ML-DSA ever weaken.

> **Unaudited.** This is new cryptographic code. It passes every NIST ACVP case, agrees with an
> independent implementation, and its building blocks are proven equal to FIPS 205
> ([PROOF.md](PROOF.md)), but no third party has reviewed it.

## Usage

```solidity
import {SLHDSA} from "slhdsa-solidity/SLHDSA.sol";

bool ok = SLHDSA.verify(set, publicKey, message, signature);            // empty context
bool ok2 = SLHDSA.verifyWithContext(set, publicKey, ctx, message, signature);
```

`set` is the parameter-set id, numbered as below. Any malformed input (unknown id, wrong key or
signature length, a context over 255 bytes) returns `false`; verification never reverts on
attacker-controlled input. This is pure SLH-DSA (FIPS 205 Algorithm 24), not HashSLH-DSA.

### Through `IPQVerifier`

`SLHDSAVerifier` is a deployable contract implementing
[`IPQVerifier`](https://github.com/skalenetwork/pq-verifier-interface), one interface for
stateless post-quantum verifiers (ML-DSA, SLH-DSA, FN-DSA; [`fndsa-solidity`](https://github.com/skalenetwork/fndsa-solidity)
implements it too), so a caller can switch scheme without changing its own code:

```solidity
import {IPQVerifier} from "pq-verifier-interface/IPQVerifier.sol";
import {PQAlgorithms} from "pq-verifier-interface/PQAlgorithms.sol";

bool ok = IPQVerifier(verifier).verify(PQAlgorithms.SLH_DSA_SHA2_128S, publicKey, message, signature);
```

It supports the ids `0x0201`–`0x0206` (SHA2-128s, 128f, 192s, 192f, 256s, 256f: the library's
sets 0–5 in the same order) and answers ERC-165 for `0x97b4ac55` (`IPQVerifier`) and
`0x01ffc9a7`. As the interface requires, it verifies pure SLH-DSA with an **empty context**, and
returns `false`, never reverting, for any other id (including the SHAKE ids `0x0211`–`0x0216`)
or malformed input. Use the library's `verifyWithContext` for a non-empty context. Only
`0x0201` and `0x0202` fit in a transaction today (see below).

## Parameter sets and gas

Gas is measured with `forge test` for a 32-byte message. The EIP-7825 per-transaction cap is
16,777,216 gas.

| id | Set | Category | Signature | Verify gas | Fits in one transaction |
|---|---|---|---|---|---|
| 0 | SLH-DSA-SHA2-128s | 1 | 7,856 B | **2.0M** | yes |
| 1 | SLH-DSA-SHA2-128f | 1 | 17,088 B | **5.5M** | yes |
| 2 | SLH-DSA-SHA2-192s | 3 | 16,224 B | 26.4M | no |
| 3 | SLH-DSA-SHA2-192f | 3 | 35,664 B | 42.8M | no |
| 4 | SLH-DSA-SHA2-256s | 5 | 29,792 B | 36.9M | no |
| 5 | SLH-DSA-SHA2-256f | 5 | 49,856 B | 51.8M | no |

**Only the category 1 sets fit in an Ethereum transaction today.** The category 3 and 5 sets
hash with SHA-512 (FIPS 205 §11.2.2), and the EVM has no SHA-512 precompile, so every one of their
thousands of hash calls runs SHA-512 in EVM code. They are implemented, tested and correct, and
usable wherever the gas limit allows (some L2s, `eth_call`, off-chain EVMs). They need a SHA-512
precompile, or an SLH-DSA precompile, to be practical on mainnet. The category 1 sets ride the
SHA-256 precompile.

The SHAKE parameter sets are not implemented: every hash would be a Keccak-f[1600] permutation
in EVM code, which is costlier still.

## Testing

```
forge test
```

19 tests in three suites: SHA-512, the library, and the `IPQVerifier` adapter.

- **NIST ACVP.** The `SLH-DSA-sigVer-FIPS205` vectors, pinned at
  `usnistgov/ACVP-Server@a7f283cdc87d2d6dd93c1bac59e5622c5f9f8324`: every case of the
  external/pure and internal groups for each SHA2 set, 28 per set (4 passing, 24 failing).
- **Differential.** Deterministic signatures from [slh-dsa](https://pypi.org/project/slh-dsa/)
  0.2.5, an independent Python implementation, at several message and context lengths. Each is
  also checked to fail under another context and with a byte flipped.
- **SHA-512** against Python's `hashlib` at every padding boundary.
- **The interface.** Every ACVP case and differential signature gives the same answer through
  `SLHDSAVerifier` as through the library with an empty context; a valid signature fails under
  every other id; unknown, other-family, SHAKE and out-of-range ids and malformed lengths return
  `false` (fuzzed for reverts); ERC-165 answers.
- `test/gen_vectors.py` regenerates every fixture from the ACVP file.

## Proofs

See [PROOF.md](PROOF.md): 23 halmos checks proving the address handling, digit extraction,
digest splitting and the SHA-256 tweakable hash equal to a line-by-line FIPS 205 transcription
for all inputs, and exactly what is tested rather than proven.

## License

MIT, see [LICENSE](LICENSE).
