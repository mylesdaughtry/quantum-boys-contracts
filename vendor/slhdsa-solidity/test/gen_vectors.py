#!/usr/bin/env python3
"""Fixture generator for test/SLHDSA.t.sol: one JSON file per SHA2 parameter set.

Two independent sources:

  * NIST ACVP, SLH-DSA-sigVer-FIPS205, pinned at
    usnistgov/ACVP-Server@a7f283cdc87d2d6dd93c1bac59e5622c5f9f8324
    (gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json): every case of the
    "external / pure" and "internal" groups for the set, passing and failing.
  * slh-dsa 0.2.5 (PyPI), an independent Python implementation of FIPS 205: deterministic
    signatures over fixed keys, for several message and context lengths. Every one is checked
    to verify in Python before it is written.

    python3 test/gen_vectors.py path/to/internalProjection.json
"""
import hashlib
import json
import os
import sys

import slhdsa
from slhdsa.lowlevel.addresses import Address
from slhdsa.lowlevel.xmss import XMSS

SETS = ["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f"]
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "vectors")


def par_of(name):
    return getattr(slhdsa, name.lower().replace("-", "_"))


def fixed_key(par, label):
    """A deterministic key pair: the three seeds are SHA-256 of a label, truncated to n."""
    n = par.n
    seed = lambda tag: hashlib.sha256(f"slhdsa-solidity/{label}/{tag}".encode()).digest()[:n]
    sk_seed, sk_prf, pk_seed = seed("sk-seed"), seed("sk-prf"), seed("pk-seed")
    pk_root = XMSS(par).node(sk_seed, 0, par.h_m, pk_seed, Address(par.d - 1, 0))
    sk = slhdsa.SecretKey((sk_seed, sk_prf, pk_seed, pk_root), par)
    return sk, pk_seed + pk_root


def main(acvp_path):
    acvp = json.load(open(acvp_path))
    os.makedirs(OUT, exist_ok=True)
    for name in SETS:
        par = par_of(name)
        cases = []
        for g in acvp["testGroups"]:
            if g["parameterSet"] != "SLH-DSA-" + name:
                continue
            iface, pre = g.get("signatureInterface"), g.get("preHash")
            if not (iface == "internal" or (iface == "external" and pre == "pure")):
                continue
            for t in g["tests"]:
                cases.append(
                    {
                        "tcId": t["tcId"],
                        "internal": iface == "internal",
                        "pk": "0x" + t["pk"].lower(),
                        "message": "0x" + t["message"].lower(),
                        "context": "0x" + t.get("context", "").lower(),
                        "signature": "0x" + t["signature"].lower(),
                        "passed": t["testPassed"],
                    }
                )
        diff = []
        sk, pk = fixed_key(par, name)
        pub = slhdsa.PublicKey((pk[: par.n], pk[par.n :]), par)
        for i, (mlen, ctx) in enumerate([(0, b""), (32, b""), (32, b"fixture-context"), (100, b"\x00" * 255)]):
            msg = hashlib.sha256(f"{name}/{i}".encode()).digest() * 4
            msg = msg[:mlen]
            sig = sk.sign_pure(msg, randomize=False, ctx=ctx)
            assert pub.verify_pure(msg, sig, ctx), (name, i)
            assert not pub.verify_pure(msg + b"x", sig, ctx), (name, i)
            diff.append({"pk": "0x" + pk.hex(), "message": "0x" + msg.hex(), "context": "0x" + ctx.hex(), "signature": "0x" + sig.hex()})
        path = os.path.join(OUT, name.lower() + ".json")
        json.dump({"acvp": cases, "diff": diff}, open(path, "w"))
        print(f"{name}: {len(cases)} ACVP cases ({sum(c['passed'] for c in cases)} passing), {len(diff)} differential -> {os.path.relpath(path)}")


if __name__ == "__main__":
    main(sys.argv[1])
