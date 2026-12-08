# Quantum Boys Seal Wallet

The holder's wallet for Quantum Boys Seals: a web page that makes and uses a Seal's two
post-quantum keys in the browser, and a command-line key tool for the same keys (the treasury uses
it to sign the launch).

- **Main key**: Falcon-512. Kept in a password-locked key file. Signs everyday actions, which wait
  in the box before they run: 3 to 30 days, picked when the Seal is made (7 suggested), and
  changeable later ("Change the wait").
- **Backup key**: SLH-DSA-SHA2-128s. Kept as an 84-character backup code written on paper. It can
  sound the alarm, recover the Seal if the main key is lost (after 7 days), and, with the main
  key, act at once.
- **Your usual wallet** (MetaMask or any browser wallet) only sends the transactions and pays the
  gas. It never holds the Seal's keys.

Nothing is installed and nothing is built: plain files, no server of its own. The page makes no
network requests besides loading its own files; it talks to the chain only through the browser
wallet (or, for testing, a node on the same machine).

## Files

| Path | What it is |
|---|---|
| `index.html`, `app.js`, `style.css` | The page |
| `config.js` | Where Quantum Boys lives on each network, with the Seal factory, Seal template and registry pinned. **Fill in after the launch.** |
| `core/abi.js` | Solidity ABI encoding and decoding (only the types used here) |
| `core/falcon.js` | Falcon-512 keys and signatures, converted to the on-chain verifier's compact forms |
| `core/slh.js` | SLH-DSA-SHA2-128s keys and signatures |
| `core/seal.js` | Every digest a Seal's keys sign, and the calls that carry the signatures |
| `core/launch.js` | The launch message rebuilt from the chain, the deployer, its nonce and the two treasury keys |
| `core/keystore.js` | Password-locked key files (scrypt + AES-256-GCM) and backup codes |
| `core/rpc.js` | Talking to the chain; revert reasons in plain words |
| `core/wallet.js` | The actions: create a Seal, the box, both-keys actions, alarm, recovery, Boys |
| `cli.js` | The key tool (offline) |
| `serve.js` | Serves the page on this machine only (`node serve.js`) |
| `vendor/@noble/…` | The four cryptography packages, pinned (see `vendor/LOCK.json`) |
| `test/core.test.js` | Unit tests (27) |
| `test/e2e.test.js` | The whole wallet against a local chain with the real verifiers (20) |
| `test/local-deploy.js`, `test/dev-chain.js` | A local chain with the launch deployed, for the tests and for trying the page |

## Use it

```bash
node serve.js
```

Then open http://127.0.0.1:8080/ in a browser that has a wallet. Any static web host works the
same way: the page is these files and nothing else.

**What the page does**

- Make new keys: shows the backup code once, with the Seal address to write on the same paper
  (and asks for two groups of the code back), saves the main key file (download, and optionally
  kept on the device, still locked), then creates the Seal.
- Use the backup code only (key file lost, or its password forgotten): finds the Seal from the
  code (or takes its address), then offers the alarm, a watchtower alarm file, and a recovery.
- Mint straight into the Seal (Boys arrive sealed), move a Boy in from your usual wallet, buy a
  listed Boy into the Seal.
- Send a Boy (to another Seal it stays sealed; to a plain wallet it is unsealed, with a warning),
  list it for sale, end a listing, send ETH out, collect sale money. A sale in the built-in market
  pays the seller 90%; the other 10% is the collection's fee (half to the treasury, half to the
  artist), and the listing and buying screens show it. Each one asks: main key
  through the box (the Seal's wait), or both keys now.
- Waiting orders: run them when ready, tear them up. Each card shows the order's fee and who gets
  it, the named sender and its last day. An order not made on this device is shown in red with a
  pointer to the alarm; one whose contents can't be read is shown as waiting ("sound the alarm
  unless you made it"), never as dead. An order is called dead only when that is proved. Orders
  made here are stored on the device with their contents, so they stay runnable. If the orders
  can't all be read, the panel says so ("do not assume there are none"); "Check again" re-reads.
- Sound the alarm (once: it can sound again only after both keys lift the lockdown); make a
  watchtower alarm file; make a recovery-cancel file (one request number, and only while there
  is no lockdown); stop a recovery you did not start (main key, only while there is no
  lockdown); start a recovery (it sounds the alarm first, so a main-key thief can't cancel it)
  and finish it; "Take back my Seal" (both keys: cancel any recovery, new backup code, lift the
  lockdown, in one action); lift a lockdown; replace either key.
- After a verifier is proved broken (frozen): the page warns and still works. New Seals are not
  made on a frozen verifier; a new main or backup key goes on a verifier the registry still
  trusts (an SLH-DSA main key if no Falcon verifier is trusted).

Before any key signs, the wallet computes what is being signed and also asks the contract's own
view for it; if they differ it refuses. The Seal factory, Seal template and registry are pinned in
`config.js`; if the chain reports others the page refuses to run, and it computes Seal addresses
only from the pinned values. For a deployment pasted into the page (no pins) it shows the three
addresses it took from the node and warns that they were not checked. A buy pays exactly the price
the buyer confirmed, or nothing.

## The key tool

```bash
node cli.js falcon-keygen --out DIR
node cli.js slh-keygen --out DIR
node cli.js slh-from-code --out DIR
node cli.js show --key FILE

# signing the launch: LAUNCH = --chain ID --deployer ADDRESS --nonce N
node cli.js falcon-sign --key DIR/falcon.key.json --in sign-this.bin --out falcon.sig LAUNCH --slh-pub slh.pub
node cli.js slh-sign --key DIR/slh.key.json --in sign-this.bin --out slh.sig LAUNCH --falcon-pub falcon.pub
node cli.js check-launch LAUNCH --falcon-pub falcon.pub --slh-pub slh.pub --in sign-this.bin
```

The artist makes their own pair with the same two keygen commands and hands over only the two
`.pub` files; their half of the fee goes to the Seal those keys make. Fees can be paid to that
address before the Seal exists, and they wait there. After the launch the artist opens
`falcon.key.json` on the page ("Open key file") and types the backup code the key tool printed.
The page works out the Seal from both keys, saves a page key file for it, and offers to create it;
whatever waited at the address is then in the Seal. They sign nothing for the launch.

A Quantum Boys message hides what it does inside its digest: a launch message and a message that
hands over the treasury look the same. So the tool does not trust `sign-this.bin`. From values you
can check on your own (the chain id, the deployer's address and the nonce plan() printed, and both
treasury public keys) it rebuilds every launch address the way plan() does, the treasury Seal and
its creation digest, prints them, and signs only if `sign-this.bin` is exactly that message. Check
the printed chain, deployer and nonce against what you know, not against `plan.json`, which comes
from the same machine as `sign-this.bin`. The signing key's own public key comes from `--key`; the
other one is its `.pub` file (raw bytes) or its key file.

Without the launch values it refuses any Quantum Boys message. `--raw` signs a file unchecked, with
a loud warning: never use it for the launch. The tool asks for passwords without echo and never
overwrites a file (unless `--force`). It writes Falcon keys and signatures in the standard forms
(897-byte key, 666-byte padded detached signature), which the deploy script takes as they are.

The treasury's SLH-DSA key can come from this tool or from OpenSSL 3.5+; both are tested. OpenSSL
checks nothing, so run `check-launch` first and sign with OpenSSL only if it passes; the SLH-DSA
`.pub` file is the 32 raw bytes (`openssl pkey -in KEY.pem -pubout -outform DER | tail -c 32`).

## Test

```bash
node --test test/core.test.js
node --test test/e2e.test.js
```

The second needs Foundry (`anvil`, `forge`) and runs the real deploy script on a throwaway local
chain (about a minute). It writes into `contracts/deploy/31337` and forge's chain-31337 folders and
removes only what it wrote; it refuses to start if a rehearsal's files are there.

To try the page by hand on a local chain:

```bash
node test/dev-chain.js
```

```bash
node serve.js
```

Then open http://127.0.0.1:8080/?rpc=http://127.0.0.1:8545 and paste the three addresses it prints.

## What was checked

- The Falcon conversions give the same bytes as the deploy script's Solidity ones (which wrap the
  verifier's own code) on NIST's test vectors, and refuse every encoding the verifier refuses.
- The ABI encoder gives the same bytes as Foundry's `cast` on the structures the Seal uses.
- noble's SLH-DSA accepts OpenSSL's signatures (pure FIPS 205, empty context), and noble's Falcon
  accepts NIST's vectors.
- On a local chain with the real verifiers: the live Falcon and SLH-DSA verifiers accept the
  wallet's signatures and refuse altered ones; a Seal is created and driven through every action
  above; every digest the wallet computes equals the contract's view, for random inputs.

Measured gas: create a Seal about 6.3M, queue an order about 3.9-4.1M, both-keys action about
6.2-6.3M, alarm about 2.2-2.3M (it varies a little from run to run). The page shows these as
estimates (`config.js`); the real gas limit is worked out by the browser wallet when it sends.

## Limits to know

- **@noble/post-quantum is not independently audited** (its authors self-audited it). Its
  Falcon signing is the most delicate part: Falcon signing uses floating point, and this
  implementation makes no claim to resist timing or other side-channel attacks. A browser on a
  shared or compromised machine is the bigger risk in practice. The audit should cover this
  folder and the four packages.
- Signing happens on the page's main thread, so the page pauses for a few seconds while the
  backup key signs.
- The page reads orders and Boys from chain events, asking in block ranges (narrower ones if the
  node refuses wide ones). If the node still won't serve some of them, only the Boys list falls
  back (to asking about every Boy, which is slower). The orders panel has no fallback: it says it
  could not check, and you should not assume there are no orders.
- Keys kept "on this device" live in the browser's storage, locked with the password. Clearing the
  browser's data deletes them: keep the downloaded file.
