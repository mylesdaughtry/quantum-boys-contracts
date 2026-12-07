#!/usr/bin/env python3
"""Builds the SLH-DSA-SHA2-128s test fixtures in test/data/.

  acvp     NIST's ACVP sigVer vectors (../vendor/nist-acvp-slhdsa/internalProjection.json),
           SHA2-128s groups only                         -> test/data/slhdsa128s-acvp.json
  openssl  fresh keys and signatures made by OpenSSL 3.5+, checked by OpenSSL too
                                                         -> test/data/slhdsa128s-openssl.json
  e2e      keys for test/SlhDsaEndToEnd.t.sol; runs that test once in record mode to learn the
           digests it needs signed, signs them with OpenSSL, writes
                                                         -> test/data/slhdsa128s-e2e.json
           then runs the test for real.
  all      all three.

Run from contracts/:   python3 -I audit/slhdsa-bench/make_fixtures.py all

Standard library and the `openssl` command only. It reads the NIST file as data and never runs
anything from ../vendor. Secret keys live in a temporary folder and are deleted at the end: the
fixtures hold public keys and signatures only. Re-run `e2e` whenever a contract change moves the
digests (the end-to-end test says so when it happens).
"""

import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile

ALG = "SLH-DSA-SHA2-128s"
PK_LEN = 32
SIG_LEN = 7856
# What PQVerify.message() puts in front of every 32-byte digest a Seal or the council checks.
PREFIX = b"QuantumBoys/v2 signed digest:"
# DER SubjectPublicKeyInfo header for an SLH-DSA-SHA2-128s key (OID 2.16.840.1.101.3.4.3.20).
SPKI_HEADER = bytes.fromhex("3030300b0609608648016503040314032100")

HERE = os.path.dirname(os.path.abspath(__file__))
CONTRACTS = os.path.dirname(os.path.dirname(HERE))
DATA = os.path.join(CONTRACTS, "test", "data")
NIST = os.path.join(os.path.dirname(CONTRACTS), "vendor", "nist-acvp-slhdsa", "internalProjection.json")


def run(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, **kw)


def hexs(b):
    return "0x" + b.hex()


class OpenSSL:
    def __init__(self, tmp):
        self.tmp = tmp
        self.n = 0
        out = run(["openssl", "version"]).stdout.decode()
        m = re.match(r"OpenSSL (\d+)\.(\d+)", out)
        if not m or (int(m[1]), int(m[2])) < (3, 5):
            sys.exit(f"need OpenSSL 3.5 or later for SLH-DSA, found: {out.strip()}")
        self.version = out.strip()

    def _path(self, name):
        self.n += 1
        return os.path.join(self.tmp, f"{self.n}-{name}")

    def keygen(self):
        sk = self._path("sk.pem")
        run(["openssl", "genpkey", "-algorithm", ALG, "-out", sk])
        der = run(["openssl", "pkey", "-in", sk, "-pubout", "-outform", "DER"]).stdout
        assert der[: len(SPKI_HEADER)] == SPKI_HEADER and len(der) == len(SPKI_HEADER) + PK_LEN, der.hex()
        pem = self._path("pk.pem")
        run(["openssl", "pkey", "-in", sk, "-pubout", "-out", pem])
        return {"sk": sk, "pkPem": pem, "pk": der[len(SPKI_HEADER):]}

    def sign(self, key, message):
        m = self._path("msg.bin")
        s = self._path("sig.bin")
        with open(m, "wb") as f:
            f.write(message)
        # Pure SLH-DSA, empty context: OpenSSL's defaults.
        run(["openssl", "pkeyutl", "-sign", "-inkey", key["sk"], "-rawin", "-in", m, "-out", s])
        with open(s, "rb") as f:
            sig = f.read()
        assert len(sig) == SIG_LEN, len(sig)
        assert self.verify(key, message, sig), "OpenSSL rejected its own signature"
        bad = bytearray(sig)
        bad[100] ^= 1
        assert not self.verify(key, message, bytes(bad)), "OpenSSL accepted a changed signature"
        return sig

    def verify(self, key, message, sig):
        m = self._path("msg.bin")
        s = self._path("sig.bin")
        with open(m, "wb") as f:
            f.write(message)
        with open(s, "wb") as f:
            f.write(sig)
        r = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", key["pkPem"], "-rawin", "-in", m, "-sigfile", s],
            capture_output=True,
        )
        return r.returncode == 0


def write(name, obj):
    path = os.path.join(DATA, name)
    with open(path, "w") as f:
        json.dump(obj, f, indent=1)
        f.write("\n")
    print(f"wrote {os.path.relpath(path, CONTRACTS)} ({os.path.getsize(path):,} bytes)")


def acvp():
    with open(NIST) as f:
        d = json.load(f)
    assert d["algorithm"] == "SLH-DSA" and d["mode"] == "sigVer" and d["revision"] == "FIPS205"
    groups = {}
    for g in d["testGroups"]:
        if g["parameterSet"] != ALG:
            continue
        kind = {"pure": "pure", "preHash": "preHash", "none": "internal"}[g["preHash"]]
        assert kind not in groups
        groups[kind] = [
            {
                "tcId": t["tcId"],
                "pk": "0x" + t["pk"].lower(),
                "message": "0x" + t["message"].lower(),
                "context": "0x" + t.get("context", "").lower(),
                "signature": "0x" + t["signature"].lower(),
                "testPassed": t["testPassed"],
                "reason": t["reason"],
                "hashAlg": t.get("hashAlg", "none"),
            }
            for t in g["tests"]
        ]
    assert set(groups) == {"pure", "preHash", "internal"}, groups.keys()
    write(
        "slhdsa128s-acvp.json",
        {
            "source": "usnistgov/ACVP-Server@c719d09ba78c58c8a2083f0967c23fafb2e088bc "
            "gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json, SLH-DSA-SHA2-128s groups",
            **groups,
            "counts": {k: len(v) for k, v in groups.items()},
        },
    )


def openssl_vectors(ossl, keys=8):
    rng = random.SystemRandom()
    lengths = [0, 1, 32, 61, 100, 1000]
    cases = []
    for k in range(keys):
        key = ossl.keygen()
        for i, n in enumerate(lengths):
            if (k + i) % 2:
                continue  # half the lengths per key keeps the suite quick; every length is covered
            msg = PREFIX + rng.randbytes(32) if n == 61 else rng.randbytes(n)
            cases.append({"key": k, "pk": hexs(key["pk"]), "message": hexs(msg), "signature": hexs(ossl.sign(key, msg))})
        print(f"  key {k + 1}/{keys}")
    write("slhdsa128s-openssl.json", {"source": ossl.version, "count": len(cases), "cases": cases})


def forge_e2e(record):
    env = dict(os.environ, SLH_FIXTURE_RECORD="true" if record else "false")
    r = subprocess.run(
        ["forge", "test", "--match-contract", "SlhDsaEndToEndTest", "-vv"],
        cwd=CONTRACTS,
        env=env,
        capture_output=True,
        text=True,
    )
    if r.returncode != 0:
        print(r.stdout[-4000:], r.stderr[-2000:])
        sys.exit("forge test failed")
    return r.stdout


KEY_NAMES = ["treasury", "alice", "aliceNew"]


def e2e(ossl):
    keys = {name: ossl.keygen() for name in KEY_NAMES}
    fixture = {"source": ossl.version, "keys": {k: hexs(v["pk"]) for k, v in keys.items()}, "sigs": {}}
    write("slhdsa128s-e2e.json", fixture)
    out = forge_e2e(record=True)
    wanted = re.findall(r"SIGN\|(\w+)\|(\w+)\|(0x[0-9a-f]{64})", out)
    if not wanted:
        print(out[-3000:])
        sys.exit("the record run printed no digests")
    for name, key, digest in wanted:
        if name in fixture["sigs"]:
            assert fixture["sigs"][name]["digest"] == digest and fixture["sigs"][name]["key"] == key, name
            continue
        msg = PREFIX + bytes.fromhex(digest[2:])
        fixture["sigs"][name] = {"key": key, "digest": digest, "sig": hexs(ossl.sign(keys[key], msg))}
        print(f"  signed {name} with {key}")
    write("slhdsa128s-e2e.json", fixture)
    out = forge_e2e(record=False)
    print("end-to-end test passes with the real signatures")


def main():
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    if what not in ("acvp", "openssl", "e2e", "all"):
        sys.exit(__doc__)
    if what in ("acvp", "all"):
        acvp()
    if what == "acvp":
        return
    tmp = tempfile.mkdtemp(prefix="slhdsa-keys-")
    try:
        ossl = OpenSSL(tmp)
        print(ossl.version)
        if what in ("openssl", "all"):
            openssl_vectors(ossl)
        if what in ("e2e", "all"):
            e2e(ossl)
    finally:
        shutil.rmtree(tmp)


if __name__ == "__main__":
    main()
