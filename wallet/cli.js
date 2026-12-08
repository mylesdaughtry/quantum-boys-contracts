#!/usr/bin/env node
// Quantum Boys key tool: make and use the two post-quantum keys from a terminal, offline.
// The treasury uses it to sign the launch (deploy/<chain>/sign-this.bin); anyone can use it to
// make a Seal's keys away from a browser.
//
//   node cli.js falcon-keygen --out DIR        DIR/falcon.pub (897 bytes) + DIR/falcon.key.json (locked)
//   node cli.js slh-keygen --out DIR           DIR/slh.pub (32 bytes) + DIR/slh.key.json (locked),
//                                              and prints the backup code once
//   node cli.js slh-from-code --out DIR        rebuild the SLH-DSA key files from a backup code
//   node cli.js show --key FILE                what a key file holds (no password needed)
//
// Signing the launch. The tool rebuilds the launch message itself from LAUNCH, values you can
// check on your own, and signs only if sign-this.bin is exactly that message:
//   LAUNCH = --chain ID --deployer ADDRESS --nonce N --falcon-pub FILE --slh-pub FILE
//   node cli.js check-launch LAUNCH --in sign-this.bin       check only (before signing with OpenSSL)
//   node cli.js falcon-sign --key FILE --in sign-this.bin --out falcon.sig LAUNCH      (666 bytes)
//   node cli.js slh-sign --key FILE --in sign-this.bin --out slh.sig LAUNCH            (7,856 bytes)
// The signing key's own public key can be left out of LAUNCH (it comes from --key). A public
// key file is the .pub file (raw bytes) or the other key's .key.json. With --raw instead of
// LAUNCH, it signs the file unchecked, with a warning: never do that for a launch.
//
// Passwords are asked for without echo. For scripts and tests only, QB_KEY_PASSWORD can carry it.
// Nothing here touches the network.
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from '@noble/hashes/utils.js';
import { toHex, fromHex, keccak, checksum } from './core/abi.js';
import * as falcon from './core/falcon.js';
import * as slh from './core/slh.js';
import { PREFIX } from './core/seal.js';
import { lock, unlock, backupCode, readBackupCode } from './core/keystore.js';
import { launchPlan, checkLaunchMessage, CHAIN_NAMES } from './core/launch.js';

const [cmd, ...rest] = process.argv.slice(2);
const opts = {};
for (let i = 0; i < rest.length; i++) {
  if (!rest[i].startsWith('--')) die(`unexpected argument: ${rest[i]}`);
  const k = rest[i].slice(2);
  if (k === 'raw' || k === 'force') opts[k] = true;
  else if (rest[i + 1] === undefined || rest[i + 1].startsWith('--')) die(`--${k} needs a value`);
  else opts[k] = rest[++i];
}

function die(msg) {
  console.error(`error: ${msg}`);
  process.exit(1);
}

function need(name) {
  if (!opts[name]) die(`--${name} is required`);
  return opts[name];
}

function writeNew(path, data) {
  if (existsSync(path) && !opts.force) die(`${path} exists; not overwriting it (add --force to)`);
  writeFileSync(path, data, { mode: 0o600 });
}

async function hiddenPrompt(question) {
  if (!process.stdin.isTTY) die('no terminal to ask for a password on (set QB_KEY_PASSWORD for scripts)');
  process.stdout.write(question);
  process.stdin.setRawMode(true);
  process.stdin.resume();
  process.stdin.setEncoding('utf8');
  return new Promise((done) => {
    let s = '';
    const onData = (ch) => {
      for (const c of ch) {
        if (c === '\r' || c === '\n') {
          process.stdin.setRawMode(false);
          process.stdin.pause();
          process.stdin.off('data', onData);
          process.stdout.write('\n');
          return done(s);
        }
        if (c === '\u0003') process.exit(130);
        if (c === '\u007f' || c === '\b') s = s.slice(0, -1);
        else s += c;
      }
    };
    process.stdin.on('data', onData);
  });
}

async function password({ confirm }) {
  if (process.env.QB_KEY_PASSWORD) return process.env.QB_KEY_PASSWORD;
  const p = await hiddenPrompt('Password: ');
  if (confirm && (await hiddenPrompt('Same password again: ')) !== p) die('the passwords differ');
  return p;
}

function loadKeyFile(path, kind) {
  const file = JSON.parse(readFileSync(path, 'utf8'));
  if (file.info?.kind !== kind) die(`${path} is not a ${kind} key file`);
  return file;
}

const LAUNCH = ['chain', 'deployer', 'nonce', 'falcon-pub', 'slh-pub'];

/** A public key from a .pub file (raw bytes) or from a key file's public part. */
function readPublicKey(path, kind) {
  const raw = new Uint8Array(readFileSync(path));
  if (raw[0] === 0x7b /* { */) {
    let file;
    try {
      file = JSON.parse(new TextDecoder().decode(raw));
    } catch {
      die(`${path}: not a key file or a public key`);
    }
    if (file.info?.kind !== kind) die(`${path} is not a ${kind} key file`);
    return fromHex(file.info.publicKey);
  }
  if (kind === 'slh-dsa-sha2-128s' && raw.length !== 32) {
    die(`${path}: an SLH-DSA public key file holds the 32 raw bytes (from OpenSSL: openssl pkey -in KEY.pem -pubout -outform DER | tail -c 32)`);
  }
  if (kind === 'falcon-512' && raw.length !== 897 && raw.length !== 1024) die(`${path}: a Falcon-512 public key is 897 bytes (or the verifier's 1,024)`);
  return raw;
}

function same(a, b) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/**
 * Rebuilds the launch message from the LAUNCH values and checks sign-this.bin against it.
 * `own` is the signing key's public key, if a key is about to sign.
 */
function checkLaunch(message, own) {
  const missing = LAUNCH.filter((k) => !opts[k] && !(own && k === `${own.alg}-pub`));
  if (missing.length) die(`to check the launch message, also give ${missing.map((k) => '--' + k).join(', ')}`);
  if (!/^\d+$/.test(opts.chain)) die('--chain: want the chain id as a number (1 is Ethereum mainnet)');
  if (!/^\d+$/.test(opts.nonce)) die("--nonce: want the deployer's nonce as a number (plan() prints it as PLAN_NONCE)");
  const keys = {};
  for (const [alg, kind] of [['falcon', 'falcon-512'], ['slh', 'slh-dsa-sha2-128s']]) {
    const given = opts[`${alg}-pub`] ? readPublicKey(opts[`${alg}-pub`], kind) : null;
    if (own?.alg === alg) {
      if (given && !same(given, own.publicKey)) die(`--${alg}-pub is not the public key of --key`);
      keys[alg] = own.publicKey;
    } else keys[alg] = given;
  }
  let plan;
  try {
    plan = launchPlan({ chainId: opts.chain, deployer: opts.deployer, nonce: opts.nonce, falconPublicKey: keys.falcon, slhPublicKey: keys.slh });
  } catch (e) {
    die(e.message);
  }
  const chainName = CHAIN_NAMES[Number(plan.chainId)] ?? 'check this is the chain you mean';
  const n = plan.nonce;
  const a = checksum;
  console.log(`Rebuilt from your values. Check each line yourself, not against plan.json:
  chain             ${plan.chainId} (${chainName})
  deployer          ${a(plan.deployer)}
  deployer nonce    ${n}
  Falcon verifier   ${a(plan.falconVerifier)}   (the deployer's nonce ${n})
  SLH-DSA verifier  ${a(plan.slhVerifier)}   (nonce ${n + 1n})
  registry          ${a(plan.registry)}   (nonce ${n + 2n})
  Seal factory      ${a(plan.factory)}   (nonce ${n + 3n})
  Seal template     ${a(plan.implementation)}   (made by the factory)
  treasury main key   ${plan.main.keyHash}   (keccak256 of the Falcon key)
  treasury backup key ${plan.backup.keyHash}   (keccak256 of the SLH-DSA key)
  treasury Seal     ${a(plan.treasury)}   (where the sale money goes)
  treasury wait     ${plan.treasuryOrderDelay / 86400n} days   (main-key orders wait this long)
  digest            ${plan.digest}`);
  try {
    checkLaunchMessage(message, plan);
  } catch (e) {
    die(e.message);
  }
  console.log('sign-this.bin matches: it creates this treasury Seal with these two keys, and nothing else.');
  return plan;
}

const RAW_WARNING = `
  ******************************************************************************************
  WARNING: --raw signs these bytes WITHOUT checking what they are.
  A Quantum Boys message hides what it does inside its 32-byte digest: it could hand over
  the treasury's keys or send its money away, and nothing here can tell. Use --raw only for
  a digest you rebuilt yourself on this machine. For the launch, use the launch check instead.
  ******************************************************************************************
`;

/**
 * The message to sign. A Quantum Boys message is signed only once the launch check has rebuilt
 * it here (or with --raw, which warns); anything else only with --raw.
 * `own`: { alg: 'falcon' | 'slh', publicKey } of the key about to sign.
 */
function readMessage(own) {
  const m = new Uint8Array(readFileSync(need('in')));
  const isSeal = m.length === PREFIX.length + 32 && PREFIX.every((b, i) => m[i] === b);
  const launch = LAUNCH.some((k) => opts[k] !== undefined);
  if (launch && opts.raw) die('--raw and the launch check do not go together: drop --raw');
  if (launch) {
    checkLaunch(m, own);
    return m;
  }
  if (opts.raw) {
    console.error(RAW_WARNING);
    if (isSeal) console.error(`signing digest ${toHex(m.subarray(PREFIX.length))} UNCHECKED`);
    return m;
  }
  if (isSeal) {
    die(
      'this is a Quantum Boys message, and its digest could hide anything. The tool signs one only after ' +
        'rebuilding it itself: add --chain, --deployer and --nonce, and the other key\'s public key ' +
        '(--falcon-pub or --slh-pub). See: node cli.js',
    );
  }
  die('that is not a Quantum Boys message (the prefix, then a 32-byte digest); add --raw to sign it anyway');
}

const commands = {
  async 'falcon-keygen'() {
    const dir = need('out');
    mkdirSync(dir, { recursive: true });
    const seed = randomBytes(falcon.SEED_LENGTH);
    const { publicKey, secretKey, compactKey } = falcon.keygen(seed);
    const keyHash = toHex(keccak(compactKey));
    const file = await lock(secretKey, await password({ confirm: true }), {
      kind: 'falcon-512',
      publicKey: toHex(publicKey),
      keyHash,
    });
    writeNew(join(dir, 'falcon.pub'), publicKey);
    writeNew(join(dir, 'falcon.key.json'), JSON.stringify(file, null, 1) + '\n');
    console.log(`wrote ${join(dir, 'falcon.pub')} and ${join(dir, 'falcon.key.json')}`);
    console.log(`key hash (keccak256 of the verifier's compact form): ${keyHash}`);
  },

  async 'check-launch'() {
    checkLaunch(new Uint8Array(readFileSync(need('in'))), null);
  },

  async 'falcon-sign'() {
    const file = loadKeyFile(need('key'), 'falcon-512');
    const message = readMessage({ alg: 'falcon', publicKey: fromHex(file.info.publicKey) });
    const secretKey = await unlock(file, await password({ confirm: false }));
    const { standard } = falcon.sign(secretKey, fromHex(file.info.publicKey), message);
    secretKey.fill(0);
    writeNew(need('out'), standard);
    console.log(`wrote ${opts.out} (${standard.length} bytes, standard padded detached form)`);
  },

  async 'slh-keygen'() {
    const dir = need('out');
    mkdirSync(dir, { recursive: true });
    const seed = randomBytes(slh.SEED_LENGTH);
    await writeSlh(dir, seed);
    console.log('\nBACKUP CODE: write it down and keep it offline, apart from the password. It is the key.');
    console.log(`\n  ${backupCode(seed)}\n`);
  },

  async 'slh-from-code'() {
    const dir = need('out');
    mkdirSync(dir, { recursive: true });
    const code = process.env.QB_BACKUP_CODE ?? (await hiddenPrompt('Backup code: '));
    await writeSlh(dir, readBackupCode(code));
  },

  async 'slh-sign'() {
    const file = loadKeyFile(need('key'), 'slh-dsa-sha2-128s');
    const message = readMessage({ alg: 'slh', publicKey: fromHex(file.info.publicKey) });
    const seed = await unlock(file, await password({ confirm: false }));
    const { publicKey, secretKey } = slh.keygen(seed);
    seed.fill(0);
    if (toHex(publicKey) !== file.info.publicKey) die('the key file is damaged (its public key does not match)');
    const sig = slh.sign(secretKey, publicKey, message);
    secretKey.fill(0);
    writeNew(need('out'), sig);
    console.log(`wrote ${opts.out} (${sig.length} bytes)`);
  },

  async show() {
    const file = JSON.parse(readFileSync(need('key'), 'utf8'));
    console.log(JSON.stringify(file.info, null, 1));
  },
};

async function writeSlh(dir, seed) {
  const { publicKey } = slh.keygen(seed);
  const keyHash = toHex(keccak(publicKey));
  const file = await lock(seed, await password({ confirm: true }), {
    kind: 'slh-dsa-sha2-128s',
    publicKey: toHex(publicKey),
    keyHash,
  });
  writeNew(join(dir, 'slh.pub'), publicKey);
  writeNew(join(dir, 'slh.key.json'), JSON.stringify(file, null, 1) + '\n');
  console.log(`wrote ${join(dir, 'slh.pub')} and ${join(dir, 'slh.key.json')}`);
  console.log(`key hash (keccak256 of the public key): ${keyHash}`);
}

if (!commands[cmd]) {
  const text = readFileSync(new URL(import.meta.url), 'utf8').split('\n');
  console.error(text.slice(1, text.findIndex((l) => l.startsWith('import'))).map((l) => l.replace(/^\/\/ ?/, '')).join('\n'));
  process.exit(cmd ? 1 : 0);
}
commands[cmd]().catch((e) => die(e.message));
