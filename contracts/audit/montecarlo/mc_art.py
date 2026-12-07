#!/usr/bin/env python3
"""Monte Carlo over the art builder's picking of the 512 Boys (art/build_art.py, make_combos).

    python3 -I contracts/audit/montecarlo/mc_art.py            (from the QB folder; about 2 minutes)

Three questions, each answered by running the REAL picking code many times:

 1. Random collections: does it always give 512 different Boys that keep the rules, or stop with a
    clear message? (2,000 random sets of layers, weights and rules.)
 2. Honest rarity: how far do the realised counts drift from the weights the owner asked for,
    because all 512 must be different? (The stand-in layers, 2,000 different seeds.)
 3. Clumping: the Boys are listed in the order they were picked, and Boy ids take the list in order
    (shifted by the reveal). Do rare Boys bunch up at the end of the list, so that one wallet's ten
    consecutive ids could get many of them? Compared with the same list shuffled.

Everything is seeded, so the numbers repeat exactly.
"""

import importlib.util
import math
import random
import statistics
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("build_art", ROOT / "art" / "build_art.py")
b = importlib.util.module_from_spec(spec)
sys.modules["build_art"] = b
spec.loader.exec_module(b)

BOYS = 512


def source(weights: list[list[int]], rules=()) -> "b.Source":
    cats = [
        b.Category(f"L{ci}", ci + 1, [b.Piece(f"P{pi}", w, Path(f"L{ci}/P{pi}"), b"") for pi, w in enumerate(ws)])
        for ci, ws in enumerate(weights)
    ]
    return b.Source(cats, list(rules), "", None)


def check(src, combos) -> None:
    assert len(combos) == BOYS and len(set(combos)) == BOYS, "not 512 different Boys"
    banned = {frozenset(r) for r in src.rules}
    for combo in combos:
        chosen = list(enumerate(combo))
        assert all(pi < len(src.categories[ci].pieces) for ci, pi in chosen), "a piece that does not exist"
        assert not any(frozenset((x, y)) in banned for i, x in enumerate(chosen) for y in chosen[i + 1:]), "a rule broken"


def random_collections(trials: int, rng: random.Random) -> dict:
    ok = refused_small = refused_stuck = 0
    drift = []
    for t in range(trials):
        layers = rng.randint(3, 9)
        weights = []
        for _ in range(layers):
            n = rng.randint(2, 12)
            style = rng.random()
            if style < 0.3:
                ws = [1] * n                                  # all equal
            elif style < 0.8:
                ws = [rng.randint(1, 60) for _ in range(n)]   # mixed
            else:
                ws = [rng.choice([1, 1, 2, 5, 200]) for _ in range(n)]  # a few very rare pieces
            weights.append(ws)
        rules = []
        for _ in range(rng.choice([0, 0, 1, 2, 4, 8])):
            a, c = rng.sample(range(layers), 2)
            rules.append(((a, rng.randrange(len(weights[a]))), (c, rng.randrange(len(weights[c])))))
        src = source(weights, rules)
        try:
            combos = b.make_combos(src, rng.randbytes(32))
        except b.ArtError as e:
            if "make only" in str(e):
                refused_small += 1
            else:
                refused_stuck += 1
            continue
        check(src, combos)
        ok += 1
        # same seed, same answer
        if t % 50 == 0:
            seed = rng.randbytes(32)
            assert b.make_combos(src, seed) == b.make_combos(src, seed), "not repeatable"
        for ci, ws in enumerate(weights):
            total = sum(ws)
            for pi, w in enumerate(ws):
                got = sum(1 for c in combos if c[ci] == pi) / BOYS
                drift.append(abs(got - w / total))
    drift.sort()
    return {
        "trials": trials, "built": ok, "refused: too few combinations": refused_small,
        "refused: could not find 512 (clear message)": refused_stuck,
        "share drift, median (percentage points)": round(100 * statistics.median(drift), 2),
        "share drift, 95th percentile": round(100 * drift[int(0.95 * len(drift))], 2),
        "share drift, worst": round(100 * drift[-1], 2),
    }


def standin_source() -> "b.Source":
    return b.read_source(ROOT / "art" / "standin")


def rarity_fidelity(seeds: int, rng: random.Random):
    src = standin_source()
    cats = src.categories
    counts = [[[] for _ in c.pieces] for c in cats]
    lists = []
    for _ in range(seeds):
        combos = b.make_combos(src, rng.randbytes(32))
        check(src, combos)
        lists.append(combos)
        for ci, c in enumerate(cats):
            for pi in range(len(c.pieces)):
                counts[ci][pi].append(sum(1 for x in combos if x[ci] == pi))
    rows = []
    for ci, c in enumerate(cats):
        total = sum(p.weight for p in c.pieces)
        for pi, p in enumerate(c.pieces):
            xs = sorted(counts[ci][pi])
            rows.append((c.name, p.name, round(BOYS * p.weight / total, 1), round(statistics.mean(xs), 1),
                         xs[int(0.025 * len(xs))], xs[int(0.975 * len(xs))]))
    return src, lists, rows


def clumping(src, lists, rng: random.Random) -> dict:
    """Rarity score of a Boy = sum over layers of -log2(share of its piece among the 512)."""
    cats = src.categories
    corr, top_in_last_quarter, best10_listed, best10_shuffled = [], [], [], []
    rare_run_listed, rare_run_shuffled = [], []
    for combos in lists:
        share = [[sum(1 for x in combos if x[ci] == pi) / BOYS for pi in range(len(c.pieces))] for ci, c in enumerate(cats)]
        score = [sum(-math.log2(share[ci][pi]) for ci, pi in enumerate(x)) for x in combos]
        pos = list(range(BOYS))
        corr.append(statistics.correlation(pos, score))
        cut = sorted(score, reverse=True)[50]              # the 51 rarest Boys
        rare = [s > cut for s in score]
        top_in_last_quarter.append(sum(rare[384:]) / max(1, sum(rare)))

        def best_window(flags):
            ring = flags + flags[:9]
            return max(sum(ring[i:i + 10]) for i in range(BOYS))

        shuffled = rare[:]
        rng.shuffle(shuffled)
        best10_listed.append(best_window(rare))
        best10_shuffled.append(best_window(shuffled))
        # a wallet holding ten consecutive ids, at a random reveal offset
        for _ in range(20):
            o = rng.randrange(BOYS)
            rare_run_listed.append(sum(rare[(o + k) % BOYS] for k in range(10)))
            rare_run_shuffled.append(sum(shuffled[(o + k) % BOYS] for k in range(10)))
    def tail(xs, n):
        return round(100 * sum(1 for x in xs if x >= n) / len(xs), 2)
    return {
        "correlation of list position with rarity (0 = none)": round(statistics.mean(corr), 3),
        "share of the 50 rarest Boys that sit in the last quarter of the list (25% = even)": f"{100 * statistics.mean(top_in_last_quarter):.1f}%",
        "most rare Boys in any ten consecutive ids, as listed (mean)": round(statistics.mean(best10_listed), 2),
        "most rare Boys in any ten consecutive ids, shuffled (mean)": round(statistics.mean(best10_shuffled), 2),
        "ten consecutive ids: mean rare Boys, as listed": round(statistics.mean(rare_run_listed), 3),
        "ten consecutive ids: mean rare Boys, shuffled": round(statistics.mean(rare_run_shuffled), 3),
        "ten consecutive ids: chance of 4 or more rare Boys, as listed": f"{tail(rare_run_listed, 4)}%",
        "ten consecutive ids: chance of 4 or more rare Boys, shuffled": f"{tail(rare_run_shuffled, 4)}%",
        "ten consecutive ids: chance of no rare Boy, as listed": f"{round(100 * sum(1 for x in rare_run_listed if x == 0) / len(rare_run_listed), 1)}%",
        "ten consecutive ids: chance of no rare Boy, shuffled": f"{round(100 * sum(1 for x in rare_run_shuffled if x == 0) / len(rare_run_shuffled), 1)}%",
    }


def main() -> int:
    rng = random.Random(20261206)
    print("== 1. random collections")
    for k, v in random_collections(2000, rng).items():
        print(f"  {k}: {v}")
    print("== 2. honest rarity (stand-in layers, 2,000 seeds): Boys per piece")
    src, lists, rows = rarity_fidelity(2000, rng)
    print(f"  {'layer':<11}{'piece':<13}{'asked':>7}{'mean':>7}{'95% of builds':>16}")
    for layer, piece, want, mean, lo, hi in rows:
        print(f"  {layer:<11}{piece:<13}{want:>7}{mean:>7}{f'{lo} to {hi}':>16}")
    print("== 3. clumping of rare Boys in the list (same 2,000 builds)")
    for k, v in clumping(src, lists, rng).items():
        print(f"  {k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
