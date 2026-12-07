# Falcon verifier benchmark (ZKNox ETHFALCON)

Source: https://github.com/ZKNoxHQ/ETHFALCON (MIT), cloned to `../../../vendor/ETHFALCON`.
- main @ 5d60fa17f98fc1ca5f1791d9145c5d81a18b6152
- experimental branch `exp/pq-verifier-gas` (fetched as local branch `exp-gas`)

Both verifiers accepted all 100 official NIST Falcon-512 round-3 KAT vectors (`test/falcon512-KAT.rsp`) and rejected tampered salt, s2 and message.

| Verifier | 32-byte message (what Seals sign) | 100 NIST vectors (33..3300-byte messages) |
| --- | --- | --- |
| `ZKNOX_falcon` (main) | 3,696,602 gas (solc 0.8.36, runs 10000) / 3,987,092 (via_ir, runs 200) | min 3.94M, mean 6.75M, max 9.82M (via_ir) |
| `ZKNOX_falcon8` (experimental) | 723,731 gas (runs 10000) / 730,610 (via_ir) | min 0.73M, mean 1.26M, max 1.83M |

Cost grows with message length (SHAKE256 hash-to-point); Seals always sign 32 bytes.

How it was run: the verifier .sol files (and `test/f1600_zknox.hex` for falcon8) were copied into an isolated Foundry project with ffi off; `kat2json.py` converts the .rsp to JSON, read with vm.parseJson. No code from the repo was executed outside the Foundry EVM.
