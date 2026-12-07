#!/usr/bin/env python3
"""Monte Carlo over the reveal: which Boy gets which of the 512 pictures.

    python3 -I contracts/audit/montecarlo/mc_reveal.py [trials]      (default 100,000; about 3 minutes)

It redoes, in plain Python, exactly what the contracts do:

    seed   = keccak256(abi.encode(blockhash(revealBlock), address(QuantumBoys)))     QuantumBoys.reveal
    offset = uint256(keccak256(abi.encode(seed, "QuantumBoys/v2:art-offset"))) % 512  renderer.comboOf
    Boy id gets combination (id - 1 + offset) % 512

with a random block hash each trial, and asks:

 1. Is every shift equally likely? (chi-square over the 512 shifts)
 2. Does a wallet holding h Boys get the single rarest picture h/512 of the time, whichever ids it holds?
 3. How much does it help to choose among k candidate reveal blocks (what a block proposer, or
    everyone agreeing to let a reveal lapse, could do)?

`vectors()` prints a few (block hash, contract address) -> offset pairs; contracts/test/Renderer.t.sol's
`test_montecarlo_offsetVectors` checks the same pairs against the real contract code.
"""

import random
import sys

MASK = (1 << 64) - 1
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
      0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
      0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
      0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK if n else x


def _f(a: list[list[int]]) -> None:
    for rc in RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x][y] ^= d[x]
        bb = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                bb[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x][y] = bb[x][y] ^ ((~bb[(x + 1) % 5][y]) & bb[(x + 2) % 5][y])
        a[0][0] ^= rc


def keccak256(data: bytes) -> bytes:
    rate = 136
    p = bytearray(data)
    p.append(0x01)
    while len(p) % rate:
        p.append(0)
    p[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(p), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(p[off + 8 * i: off + 8 * i + 8], "little")
        _f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"

TAG = b"QuantumBoys/v2:art-offset"
TAG_ENC = (0x40).to_bytes(32, "big") + len(TAG).to_bytes(32, "big") + TAG + b"\x00" * (-len(TAG) % 32)


def reveal_seed(block_hash: bytes, boys: bytes) -> bytes:
    return keccak256(block_hash + b"\x00" * 12 + boys)          # abi.encode(bytes32, address)


def offset_of(seed: bytes) -> int:
    return int.from_bytes(keccak256(seed + TAG_ENC), "big") % 512  # abi.encode(bytes32, string)


def vectors() -> None:
    boys = bytes.fromhex("a513e6e4b8f2a923d98304ec87f64353c4d5c853")
    for i in range(1, 6):
        h = keccak256(b"mc reveal vector %d" % i)
        s = reveal_seed(h, boys)
        print(f"  blockhash 0x{h.hex()} -> seed 0x{s.hex()} -> offset {offset_of(s)}")


def main(trials: int) -> int:
    rng = random.Random(20261206)
    boys = bytes.fromhex("a513e6e4b8f2a923d98304ec87f64353c4d5c853")
    counts = [0] * 512
    offsets = []
    for _ in range(trials):
        o = offset_of(reveal_seed(rng.randbytes(32), boys))
        counts[o] += 1
        offsets.append(o)
    exp = trials / 512
    chi = sum((c - exp) ** 2 / exp for c in counts)
    # 511 degrees of freedom: mean 511, sd about 32; 99% of fair runs fall under about 588
    print("== 1. every shift equally likely?")
    print(f"  trials {trials}; each of the 512 shifts expected {exp:.1f} times; least {min(counts)}, most {max(counts)}")
    print(f"  chi-square {chi:.1f} (a fair draw gives about 511, and under 588 in 99% of runs)")

    print("== 2. chance a wallet gets the single rarest picture (it sits at list position 0 here)")
    for name, ids in (("ids 1-10 (ten in a row)", range(1, 11)), ("ids 503-512", range(503, 513)),
                      ("ten ids spread out", range(7, 512, 51)), ("one id, #256", [256]), ("50 ids in a row", range(100, 150))):
        ids = list(ids)
        hits = sum(1 for o in offsets if any((i - 1 + o) % 512 == 0 for i in ids))
        print(f"  {name:<26} holds {len(ids):>2}: got it {100 * hits / trials:.2f}% of the time (fair share {100 * len(ids) / 512:.2f}%)")

    print("== 3. choosing among k candidate reveal blocks (holder of ten Boys in a row wants the rarest picture)")
    ids = list(range(1, 11))
    for k in (1, 2, 5, 10, 50, 512):
        n = trials // k
        wins = 0
        for t in range(n):
            wins += any(any((i - 1 + offsets[t * k + j]) % 512 == 0 for i in ids) for j in range(k))
        print(f"  k = {k:>3}: {100 * wins / n:6.2f}%   (formula 1 - (1 - 10/512)^k = {100 * (1 - (1 - 10 / 512) ** k):.2f}%)")
    print("== vectors for the cross-check against the contract")
    vectors()
    return 0


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 100_000))
