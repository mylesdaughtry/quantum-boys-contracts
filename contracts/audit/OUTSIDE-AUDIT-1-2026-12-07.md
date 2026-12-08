# Outside audit 1 (AI audit service, 2026-12-07)

A close summary of the report the owner received (the one quotation is marked). Our answers are
in `FINDINGS.md` ("Outside audit 1"), where the findings are numbered OA-1 to OA-3.

| | |
|---|---|
| Repository | https://github.com/mylesdaughtry/quantum-boys-contracts.git |
| Commit | `fa5c7ffa477c6dc17a7e55a11cbea427b45a5a3f` (the freeze of 2026-12-07) |
| Job | `4cef1e10-50cb-4d28-b38c-555f3c46b0a7` |
| Judged | 2026-12-07 21:48 UTC |
| Findings | 1 medium · 2 low |
| Judge's submission | `a3c88bb1c9f0af537fc9c5c00352c037e6e607e0d96e2a153266ee971035101b` |

Four agents audited the code at `fa5c7ff`, each in one area (math, permissions, economics,
control flow), and a judge reproduced, merged and ranked what they found, then read the code once
more itself. The brief asked them to look hardest at the post-quantum path: the two verifiers and
the libraries under them, the adapter, what a Seal signs, any path where an ordinary Ethereum key
moves a sealed Boy or the treasury, and the registry's canary freeze.

The judge also wrote: "I read both launch verifiers and the libraries under them against Falcon
round 3 and FIPS 205 and found no such flaw in them."

## OA-1 (medium): the canary freeze only catches forgeries made from nothing

`src/seal/VerifierRegistry.sol:155`, `prove()`.

`prove()` accepts one kind of evidence: the verifier accepts a signature under a canary key. A
canary key is uniformly random: for Falcon it is a uniform h with no short (f, g) behind it, and no
signature under any canary key has ever existed. So two families of break can't be shown on a
canary, though they work on every holder's key:

1. Flaws that turn an accepted (key, message, signature) into another accepted one: a message not
   fully bound (hash-to-point, SHAKE absorb or H_msg mistakes, truncation), a malleable salt, s2 or
   R, a FORS index or WOTS+ checksum mistake that lets the secrets one real signature reveals be
   reused. Holders' keys always supply the starting material: `createSeal`, `queue`,
   `executeWithBoth`, `lockdown` and `startRecovery` publish a public key and a signature in
   calldata.
2. Key recovery that uses a real key's structure (NTRU key recovery from h = g/f, or signer
   leakage, KNOWN-STATE A9).

For these the freeze never comes: `isTrusted` stays true, forged orders run after 3 days, a
forged `cancelRecoveryWithSignature` acts at once, listings stay buyable, `isProtected()` stays
true; on the backup side a forged lockdown shuts the main key out and a forged `startRecovery`
takes the Seal after 7 days. Only a holder who notices (nothing watches a Seal, A14) and has both
keys can answer. This is the case A2 names as reopening it.

Reproduced with a stand-in verifier that ignores the message: a holder's published `createSeal`
signature queued a 1 ETH withdrawal nobody signed, which ran 3 days later; `prove()` refused all 8
canary proofs built from it (`NotBroken`).

Suggested fix: a second kind of canary per algorithm, genuinely generated key pairs with a fixed
list of published (message, signature) pairs whose hashes the registry stores; a proof is any
accepted (message, signature) under such a key that is not on the list. Cost: a key ceremony, and
whoever kept a private half could freeze that algorithm's verifiers at will (stops main-key-only
actions and kills recoveries; moves nothing), a power D3 says nobody has. If the owner does not want
that trade, A2 and the registry's comments should say the canary covers only from-nothing forgeries,
and the wallet should treat watching plus both keys as the only defence against the rest.

## OA-2 (low): `minGas` checked once, before the per-call costs

`src/seal/Seal.sol:469`.

`_run` compared `gasleft() / 64 * 63` with `terms.minGas` once, before the executing flag, the
results array, the copy of each call's data to memory and the CALL's own charges (2,600 cold
account, 9,000 value, 25,000 new account), and never again for later calls. At the lowest gas limit
that did not revert, the callee started below `minGas`, yet the action counted (order deleted or
nonce spent, relayer fee paid). Harm needs an external target that survives running short (a
try/catch, a recorded low-level failure). Measured: `run` with `minGas` 200,000 handed the call
189,553; `executeWithBoth` with 300,000 and 40,000 bytes of data handed it 273,237.

Suggested fix: enforce the floor where the gas is forwarded, before each CALL with its worst-case
cost added, or after each call as OpenZeppelin's ERC2771Forwarder does.

## OA-3 (low): a voided alarm comes back after `setBackup`

`src/seal/Seal.sol:529`, `_setBackup`.

`locked()` is `lockedDown && registry.isTrusted(backup.verifier)`, so an alarm stops counting
when the backup verifier is frozen. But `_setBackup` left `lockedDown` set, so moving the backup
key to a sound SLH-DSA verifier (the repair after a freeze) brought the old alarm back, with no
`LockedDown` event: `queue`, `run` and `cancelRecoveryWithSignature` reverted `Locked` until a
further both-keys `endLockdown`. The same flag outlived a stolen backup key replaced by both keys.

Suggested fix: clear `lockedDown` in `_setBackup`, or store which verifier or epoch sounded the
alarm and compare it in `locked()`.
