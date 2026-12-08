// A throwaway local chain (anvil) with the whole launch deployed the real way: the deploy script,
// the real verifiers, and treasury keys made and used by the key tool (cli.js).
//
// It writes into contracts/deploy/31337 and forge's broadcast/cache folders for chain 31337, and
// stop() removes only what it wrote. It refuses to start if a rehearsal's output is there (an
// empty deploy/31337, which forge test leaves, is fine).
import { spawn, execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, readFileSync, copyFileSync, mkdirSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Chain, httpProvider } from '../core/rpc.js';
import { createAddress, launchPlan } from '../core/launch.js';

const WALLET = new URL('..', import.meta.url).pathname;
export const CONTRACTS = new URL('../../contracts/', import.meta.url).pathname;
export const ACCOUNTS = {
  deployer: '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266', // anvil's test accounts
  holder: '0x70997970c51812dc3a010c7d01b50e0d17dc79c8',
  buyer: '0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc',
  watchtower: '0x90f79bf6eb2c4f870365e785982e1f101e93b906',
};
const SCRIPT = 'script/DeployQuantumBoys.s.sol:DeployQuantumBoys';
const OUT = 'deploy/31337';
const OUT_FILES = ['treasury-falcon.pub', 'treasury-slh.pub', 'artist-falcon.pub', 'artist-slh.pub', 'sign-this.bin', 'plan.json', 'treasury-falcon.sig', 'treasury-slh.sig'];
const FORGE_RUN = ['broadcast/DeployQuantumBoys.s.sol/31337', 'cache/DeployQuantumBoys.s.sol/31337'];
const PASSWORD = 'local chain only, throwaway';

/** The address of the contract `deployer` creates with nonce `n`. */
export const createdAddress = (deployer, n) => createAddress(deployer, BigInt(n));

function forge(args, env) {
  return execFileSync('forge', ['script', SCRIPT, ...args], {
    cwd: CONTRACTS,
    env: { ...process.env, DRY_RUN: 'false', ...env },
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function cli(args) {
  return execFileSync('node', ['cli.js', ...args], { cwd: WALLET, env: { ...process.env, QB_KEY_PASSWORD: PASSWORD }, encoding: 'utf8' });
}

/**
 * Starts anvil on `port` and deploys. Returns { rpc, chain, plan, boys, treasuryKeys, artist, pins, stop }.
 * `mintStartIn`: seconds from now until the sale opens.
 */
export async function deployLocal({ port, mintStartIn = 86400, say = () => {} }) {
  const outExisted = existsSync(join(CONTRACTS, OUT));
  if (outExisted && readdirSync(join(CONTRACTS, OUT)).length) throw new Error(`contracts/${OUT} has files (a rehearsal's?); move them away first`);
  for (const p of FORGE_RUN) if (existsSync(join(CONTRACTS, p))) throw new Error(`contracts/${p} exists (a rehearsal's?); move it away first`);

  const rpc = `http://127.0.0.1:${port}`;
  const anvil = spawn('anvil', ['--hardfork', 'osaka', '--port', String(port), '--silent'], { stdio: 'ignore' });
  const keysDir = mkdtempSync(join(tmpdir(), 'qb-local-keys-'));
  const stop = () => {
    anvil.kill();
    rmSync(keysDir, { recursive: true, force: true });
    for (const f of OUT_FILES) rmSync(join(CONTRACTS, OUT, f), { force: true });
    if (!outExisted) rmSync(join(CONTRACTS, OUT), { recursive: true, force: true });
    for (const p of FORGE_RUN) rmSync(join(CONTRACTS, p), { recursive: true, force: true });
    for (const p of ['broadcast/DeployQuantumBoys.s.sol', 'broadcast', 'cache/DeployQuantumBoys.s.sol']) {
      const d = join(CONTRACTS, p);
      if (existsSync(d) && readdirSync(d).length === 0) rmSync(d, { recursive: true });
    }
  };
  try {
    const chain = new Chain(httpProvider(rpc));
    for (let i = 0; ; i++) {
      try {
        await chain.chainId();
        break;
      } catch (e) {
        if (i > 100) throw e;
        await new Promise((ok) => setTimeout(ok, 100));
      }
    }

    say("making the treasury's keys with the key tool");
    const out = join(CONTRACTS, OUT);
    mkdirSync(out, { recursive: true });
    cli(['falcon-keygen', '--out', keysDir]);
    cli(['slh-keygen', '--out', keysDir]);
    copyFileSync(join(keysDir, 'falcon.pub'), join(out, 'treasury-falcon.pub'));
    copyFileSync(join(keysDir, 'slh.pub'), join(out, 'treasury-slh.pub'));
    say("making the artist's keys (only their public halves go into the launch)");
    const artistDir = join(keysDir, 'artist');
    mkdirSync(artistDir);
    cli(['falcon-keygen', '--out', artistDir]);
    // The key tool prints the backup code last: the artist types it into the page after the launch.
    const artistBackupCode = cli(['slh-keygen', '--out', artistDir]).trim().split('\n').at(-1).trim();
    copyFileSync(join(artistDir, 'falcon.pub'), join(out, 'artist-falcon.pub'));
    copyFileSync(join(artistDir, 'slh.pub'), join(out, 'artist-slh.pub'));
    const env = {
      EXPECTED_CHAIN_ID: '31337',
      TREASURY_FALCON_PK: `${OUT}/treasury-falcon.pub`,
      TREASURY_SLH_PK: `${OUT}/treasury-slh.pub`,
      ARTIST_FALCON_PK: `${OUT}/artist-falcon.pub`,
      ARTIST_SLH_PK: `${OUT}/artist-slh.pub`,
      ALLOW_PLACEHOLDER_ART: 'true',
      ART_FILE: 'test/data/art-standin/art.bin', // the stand-in art, whatever is in art/build
    };
    say('plan');
    forge(['--sig', 'plan()', '--rpc-url', rpc, '--sender', ACCOUNTS.deployer], env);
    const plan = JSON.parse(readFileSync(join(out, 'plan.json'), 'utf8'));

    // The key tool's own rebuild of the launch must agree with plan() on every address.
    const mine = launchPlan({
      chainId: 31337n,
      deployer: ACCOUNTS.deployer,
      nonce: 0n,
      falconPublicKey: new Uint8Array(readFileSync(join(keysDir, 'falcon.pub'))),
      slhPublicKey: new Uint8Array(readFileSync(join(keysDir, 'slh.pub'))),
    });
    for (const [k, want] of [['falconVerifier', mine.falconVerifier], ['slhDsaVerifier', mine.slhVerifier], ['registry', mine.registry], ['sealFactory', mine.factory], ['treasurySeal', mine.treasury], ['digest', mine.digest]]) {
      if (String(plan[k]).toLowerCase() !== want) throw new Error(`plan.json ${k} is ${plan[k]}, but the key tool rebuilds ${want}`);
    }

    say('the treasury signs, each key on its own, only what the key tool rebuilt itself');
    const launch = ['--chain', '31337', '--deployer', ACCOUNTS.deployer, '--nonce', '0'];
    cli(['falcon-sign', '--key', join(keysDir, 'falcon.key.json'), '--in', join(out, 'sign-this.bin'), '--out', join(out, 'treasury-falcon.sig'), ...launch, '--slh-pub', join(keysDir, 'slh.pub')]);
    cli(['slh-sign', '--key', join(keysDir, 'slh.key.json'), '--in', join(out, 'sign-this.bin'), '--out', join(out, 'treasury-slh.sig'), ...launch, '--falcon-pub', join(keysDir, 'falcon.pub')]);

    say('run (7 transactions, plus one per art data contract)');
    const now = await chain.now();
    Object.assign(env, {
      PLAN_NONCE: '0',
      MINT_START: String(now + BigInt(mintStartIn)),
      MINT_END: String(now + BigInt(mintStartIn) + 30n * 86400n),
      TREASURY_FALCON_SIG: `${OUT}/treasury-falcon.sig`,
      TREASURY_SLH_SIG: `${OUT}/treasury-slh.sig`,
    });
    forge(['--rpc-url', rpc, '--broadcast', '--unlocked', '--sender', ACCOUNTS.deployer, '--slow'], env);
    // QuantumBoys is the deployer's last transaction.
    const sent = Number(BigInt(await chain.rpc('eth_getTransactionCount', [ACCOUNTS.deployer, 'latest'])));
    const boys = createdAddress(ACCOUNTS.deployer, sent - 1);
    say('re-check the live contracts');
    forge(['--sig', 'verifyDeployment()', '--rpc-url', rpc], { ...env, QB_BOYS: boys });
    const treasuryKeys = {
      falconPub: new Uint8Array(readFileSync(join(out, 'treasury-falcon.pub'))),
      slhPub: new Uint8Array(readFileSync(join(out, 'treasury-slh.pub'))),
    };
    // What config.js would pin for this deployment (the Seal template comes from the rebuild).
    const pins = { registry: mine.registry, sealFactory: mine.factory, sealImplementation: mine.implementation };
    // The artist's main key file and backup code, as the key tool left them (for the page's path).
    const artist = {
      falconKeyFile: JSON.parse(readFileSync(join(artistDir, 'falcon.key.json'), 'utf8')),
      backupCode: artistBackupCode,
      password: PASSWORD,
    };
    return { rpc, chain, plan, boys, treasuryKeys, artist, pins, stop };
  } catch (e) {
    stop();
    throw e;
  }
}
