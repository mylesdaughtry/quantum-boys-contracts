#!/usr/bin/env python3
"""Monte Carlo: does a holder win the race against a thief who has ONE of the Seal's two keys?

    python3 -I contracts/audit/montecarlo/mc_race.py        (a few seconds)

The rules, from contracts/src/seal/Seal.sol:
  - A thief with a copy of the MAIN key can only queue an order; it runs after the Seal's wait
    (orderDelay), which the holder picks: 3 to 30 days, 7 suggested (owner, 2026-12-07). The holder
    stops it by tearing the order up, sounding the alarm with the backup key, or moving the Boy out
    with both keys. So the holder has their wait; the tables show 3, 7 and 30 days.
  - A thief with a copy of the BACKUP key can lock the Seal down and start a recovery; it finishes
    after RECOVERY_DELAY = 7 days. The holder (who still has both keys) moves the Boy out with both
    keys. So the holder has 7 days. A watchtower can NOT stop this one by itself: the pre-signed
    cancel it holds is refused during a lockdown (Seal.cancelRecoveryWithSignature), and the thief
    locks down first. All it can do is tell the holder.
  - A thief with both keys wins at once. Not modelled: nothing on chain can help.

What is random here (these are ASSUMPTIONS about people, not facts about the code; change them at
the top of the file):
  - when the holder next looks at their Seal: they look every `gap` days on average, either like
    clockwork (the theft lands at a random moment between two looks) or irregularly (exponential gaps);
  - how long they then take to act: median 6 hours, sometimes days (finding the paper backup code,
    being away), log-normal;
  - an optional watchtower: a service that watches the Seal. It is up `uptime` of the time; when up
    it reacts within an hour; outages last 12 hours on average. Against a main-key thief it sounds
    the holder's pre-signed alarm itself. Against a backup-key thief it can only alert the holder,
    who then still needs their own time to act.

The answer is the chance the thief's order or recovery goes through before anyone stops it.
"""

import math
import random
import sys

DAY = 24.0
TRIALS = 200_000
ACT_MEDIAN_H, ACT_SIGMA = 6.0, 1.2       # log-normal: median 6 h, about 5% of holders take over 43 h
OUTAGE_MEAN_H = 12.0


def holder_notices(rng: random.Random, gap_days: float, clockwork: bool) -> float:
    return rng.uniform(0, gap_days * DAY) if clockwork else rng.expovariate(1 / (gap_days * DAY))


def holder_acts(rng: random.Random) -> float:
    return ACT_MEDIAN_H * math.exp(rng.gauss(0, ACT_SIGMA))


def watchtower_reaction(rng: random.Random, uptime: float) -> float:
    """Hours until the watchtower acts. Down with probability 1 - uptime at the moment of the theft."""
    t = 0.0
    while rng.random() > uptime:            # in an outage: wait it out, then it may be down again
        t += rng.expovariate(1 / OUTAGE_MEAN_H)
    return t + rng.uniform(0, 1)


def lost(rng, window_days, gap_days, clockwork, uptime, tower_acts) -> bool:
    notice = holder_notices(rng, gap_days, clockwork)
    if uptime is None:
        t = notice + holder_acts(rng)
    elif tower_acts:                         # the watchtower stops it itself
        t = min(notice + holder_acts(rng), watchtower_reaction(rng, uptime))
    else:                                    # the watchtower only tells the holder
        t = min(notice, watchtower_reaction(rng, uptime)) + holder_acts(rng)
    return t > window_days * DAY


def table(window_days: float, title: str, tower_acts: bool, rng: random.Random) -> None:
    print(f"== {title} (the holder has {window_days:g} days)")
    kind = "watchtower" if tower_acts else "alert service"
    cols = [(f"no {kind}", None), (f"{kind} up 90%", 0.90), ("up 99%", 0.99), ("up 99.9%", 0.999)]
    print(f"  {'the holder looks':<34}" + "".join(f"{name:>20}" for name, _ in cols))
    for label, gap, clock in (("every day, like clockwork", 1, True), ("every 3 days, like clockwork", 3, True),
                              ("every week, like clockwork", 7, True), ("about weekly, irregular", 7, False),
                              ("about every 2 weeks, irregular", 14, False), ("about monthly, irregular", 30, False)):
        row = []
        for _, up in cols:
            n = sum(lost(rng, window_days, gap, clock, up, tower_acts) for _ in range(TRIALS))
            p = n / TRIALS
            row.append(f"{100 * p:.2f}%" if p >= 0.0001 else ("under 0.01%" if n else "0 in 200,000"))
        print(f"  {label:<34}" + "".join(f"{c:>20}" for c in row))


def main() -> int:
    rng = random.Random(20261206)
    for wait in (3, 7, 30):
        table(wait, f"main key stolen, a {wait}-day wait: the thief's order runs; a watchtower can sound the alarm itself", True, rng)
    table(7, "backup key stolen: the thief's recovery finishes; a watchtower can only alert the holder", False, rng)
    return 0


if __name__ == "__main__":
    sys.exit(main())
