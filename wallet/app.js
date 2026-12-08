// The Seal Wallet page. All signing happens here, in the browser, with the wallet core (core/).
// The connected wallet (window.ethereum) only sends transactions and pays their gas. For testing,
// or to use your own node, open the page with ?rpc=http://127.0.0.1:8545 (local nodes only).
//
// Nothing from the chain or from files is put into the page as HTML: text only, and images only
// as data:image URLs.
import { DEPLOYMENTS, GAS } from './config.js';
import { Chain, httpProvider } from './core/rpc.js';
import { SealWallet, mainSigner, slhSigner, backupSigner, listingProblem, orderFee } from './core/wallet.js';
import * as falcon from './core/falcon.js';
import * as S from './core/seal.js';
import { lock, unlock, backupCode, readBackupCode, MIN_PASSWORD } from './core/keystore.js';
import { toHex, fromHex, checksum, parseAddress, decodeCall } from './core/abi.js';

const $ = (id) => document.getElementById(id);
const app = {
  chain: null, // Chain
  wallet: null, // SealWallet
  account: null, // connected account (pays gas)
  chainId: null,
  dep: null, // deployment addresses
  file: null, // the open main key file (still locked at rest)
  main: null, // main-key signer, while the key is open
  mode: null, // 'main': a main key is open; 'backup': only the backup code was checked
  seal: null, // the Seal's address
  state: null, // its last read state, or null if not created yet
};

// ------------------------------------------------------------------ small helpers

function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (v === true) el.setAttribute(k, '');
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : String(kid));
  return el;
}

function log(msg, cls = '') {
  const line = h('div', { class: cls }, `${new Date().toLocaleTimeString()}  ${msg}`);
  $('log').prepend(line);
}

const tick = () => new Promise((ok) => setTimeout(ok, 40)); // let the page repaint before heavy work

async function busy(msg, fn) {
  $('busy').textContent = msg;
  $('busy').classList.add('on');
  await tick();
  try {
    return await fn();
  } finally {
    $('busy').classList.remove('on');
  }
}

/** Runs an action, logging its outcome; errors are shown, not thrown. */
async function run(label, fn) {
  try {
    const out = await fn();
    if (out !== undefined && out !== false) log(`${label}: done`, 'ok');
    return out;
  } catch (e) {
    if (e?.cancelled) return;
    console.error(e);
    log(`${label}: ${e.message ?? e}`, 'err');
    await say('That did not work', String(e.message ?? e));
  }
}

function fmtEth(wei) {
  const s = BigInt(wei).toString().padStart(19, '0');
  const whole = s.slice(0, -18);
  const frac = s.slice(-18).replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole;
}

/** A wait in seconds, in words. */
function fmtDays(seconds) {
  const s = Number(BigInt(seconds));
  if (s % 86400 === 0) return s === 86400 ? '1 day' : `${s / 86400} days`;
  return `${(s / 86400).toFixed(1)} days`;
}

/** Days typed by the holder, as a wait in seconds (whole days, 3 to 30). */
function waitOf(text) {
  const n = Number(text);
  if (!Number.isInteger(n) || n < 3 || n > 30) throw new Error('Pick a whole number of days from 3 to 30.');
  return BigInt(n) * 86400n;
}

function parseEth(text) {
  const m = /^\s*(\d+)(?:\.(\d{0,18}))?\s*$/.exec(text);
  if (!m) throw new Error(`not an ETH amount: ${text}`);
  return BigInt(m[1]) * 10n ** 18n + BigInt((m[2] ?? '').padEnd(18, '0') || '0');
}

const mgas = (what) => `${(Number(GAS[what]) / 1e6).toFixed(1)} million`;
const short = (a) => (a ? `${a.slice(0, 6)}…${a.slice(-4)}` : '');
const addr = (a) => checksum(a);
const when = (ts) => new Date(Number(ts) * 1000).toLocaleString();

function download(name, data) {
  const blob = new Blob([typeof data === 'string' ? data : JSON.stringify(data, null, 1) + '\n'], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  h('a', { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

function cancelled() {
  const e = new Error('cancelled');
  e.cancelled = true;
  return e;
}

// ------------------------------------------------------------------ dialogs

/**
 * Shows a dialog. `buttons`: [{ label, value, cls, check }]; `check` may throw to keep it open.
 * Resolves with the button's value; Escape or a value of null rejects as cancelled.
 */
function dialog(title, body, buttons) {
  const dlg = $('dlg');
  dlg.replaceChildren();
  const err = h('p', { class: 'notice bad', hidden: true });
  return new Promise((resolve, reject) => {
    const close = (fn) => {
      dlg.oncancel = null;
      dlg.close();
      fn();
    };
    const row = h(
      'div',
      { class: 'buttons' },
      buttons.map((b) =>
        h(
          'button',
          {
            class: b.cls ?? '',
            onclick: async () => {
              if (b.value === null) return close(() => reject(cancelled()));
              try {
                if (b.check) await b.check();
                close(() => resolve(b.value));
              } catch (e) {
                err.textContent = e.message;
                err.hidden = false;
              }
            },
          },
          b.label,
        ),
      ),
    );
    dlg.append(h('h2', {}, title), ...[body].flat().filter((x) => x != null && x !== false), err, row);
    // Enter in a one-line field presses the dialog's main button.
    dlg.onkeydown = (e) => {
      if (e.key !== 'Enter' || e.target.tagName !== 'INPUT' || e.target.type === 'checkbox') return;
      e.preventDefault();
      (row.querySelector('button.primary') ?? row.lastElementChild)?.click();
    };
    dlg.oncancel = () => {
      dlg.oncancel = null;
      reject(cancelled()); // Escape; the dialog then closes itself
    };
    dlg.showModal();
  });
}

const CANCEL = { label: 'Cancel', value: null };
const say = (title, text) => dialog(title, [h('p', {}, text)], [{ label: 'OK', value: true, cls: 'primary' }]).catch(() => {});
const confirmIt = (title, text, label = 'Go ahead', cls = 'primary') =>
  dialog(title, [h('p', {}, text)], [CANCEL, { label, value: true, cls }]);

async function askPassword(title, { twice = false, note } = {}) {
  const p1 = h('input', { type: 'password', class: 'wide', autocomplete: twice ? 'new-password' : 'current-password' });
  const p2 = h('input', { type: 'password', class: 'wide', autocomplete: 'new-password' });
  const body = [note ? h('p', { class: 'dim' }, note) : null, h('label', {}, 'Password', p1)];
  if (twice) body.push(h('label', {}, 'Same password again', p2));
  setTimeout(() => p1.focus(), 50);
  await dialog(title, body, [
    CANCEL,
    {
      label: 'OK',
      value: true,
      cls: 'primary',
      check: () => {
        if (twice && [...p1.value].length < MIN_PASSWORD) throw new Error(`Use at least ${MIN_PASSWORD} characters.`);
        if (twice && p1.value !== p2.value) throw new Error('The two passwords differ.');
      },
    },
  ]);
  return p1.value;
}

/**
 * Asks for the backup code and returns its signer, refusing a code for another key.
 * `wantKeyHash` null: any valid code. `verifier`: the backup key's verifier (the Seal's, by default).
 */
async function askBackup(why, wantKeyHash = app.state?.backup.keyHash ?? app.file?.info.backupKeyHash, verifier = null) {
  const input = h('textarea', { rows: 3, class: 'wide mono', autocomplete: 'off', spellcheck: 'false' });
  let signer;
  setTimeout(() => input.focus(), 50);
  await dialog(
    'Backup code needed',
    [h('p', {}, why), h('label', {}, 'Your backup code (84 characters; spaces and dashes are fine)', input)],
    [
      CANCEL,
      {
        label: 'Use it',
        value: true,
        cls: 'primary',
        check: () => {
          const seed = readBackupCode(input.value);
          const v = verifier ?? app.state?.backup.verifier ?? app.file?.info.backupVerifier ?? app.wallet.slhVerifier;
          signer = slhSigner(v, seed);
          seed.fill(0);
          if (wantKeyHash && signer.key.keyHash.toLowerCase() !== wantKeyHash.toLowerCase()) {
            signer = null;
            throw new Error("That code is valid, but it is not this Seal's backup key.");
          }
        },
      },
    ],
  );
  input.value = '';
  return signer;
}

/**
 * Shows a new backup code, with the Seal it belongs to, and has two groups typed back in, so it
 * was really written down.
 */
async function showNewBackupCode(code, seal) {
  const groups = code.split('-');
  const [a, b] = [2, 16];
  const ia = h('input', { class: 'mono w110', autocomplete: 'off' });
  const ib = h('input', { class: 'mono w110', autocomplete: 'off' });
  const ok = h('input', { type: 'checkbox' });
  await dialog(
    'Write down your backup code',
    [
      h('p', {}, 'This code IS your backup key. Write it on paper and keep it somewhere safe, apart from your computer and your password. It is shown only now.'),
      h('div', { class: 'code' }, code.replaceAll('-', ' ')),
      h('p', {}, 'Write your Seal address on the same paper. With only the code, you need it to find your Seal:'),
      h('div', { class: 'code small' }, addr(seal)),
      h('p', { class: 'dim' }, 'Anyone with the code can lock your Seal and, after 7 days, take it over. Once they sound the alarm, your main key alone cannot stop them: only both keys together can ("Take back my Seal"). Without the code, a lost main key cannot be replaced.'),
      h('label', { class: 'row' }, ok, 'I wrote down the code and the Seal address'),
      h('div', { class: 'row' }, h('label', {}, `Group ${a + 1}`, ia), h('label', {}, `Group ${b + 1}`, ib)),
    ],
    [
      {
        label: 'Continue',
        value: true,
        cls: 'primary',
        check: () => {
          if (!ok.checked) throw new Error('Tick the box once it is written down.');
          const norm = (s) => s.toUpperCase().replace(/\s/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
          if (norm(ia.value) !== groups[a] || norm(ib.value) !== groups[b]) throw new Error('Those groups do not match the code. Check what you wrote.');
        },
      },
    ],
  );
}

// ------------------------------------------------------------------ key files

const SAVED = 'qb.keys';
const savedKeys = () => JSON.parse(localStorage.getItem(SAVED) ?? '[]');

function saveKey(file) {
  const keep = savedKeys().filter((f) => f.info.keyHash !== file.info.keyHash);
  localStorage.setItem(SAVED, JSON.stringify([...keep, file]));
}

function forgetKey(keyHash) {
  localStorage.setItem(SAVED, JSON.stringify(savedKeys().filter((f) => f.info.keyHash !== keyHash)));
}

function renderSavedKeys() {
  const mine = savedKeys().filter((f) => f.info.chainId === String(app.chainId));
  $('saved-keys').replaceChildren(
    ...(mine.length ? [h('h3', {}, 'Kept on this device (password-locked)')] : []),
    ...mine.map((f) =>
      h(
        'div',
        { class: 'row' },
        h('button', { onclick: () => run('Open key', () => openKey(f)) }, `Open the key for Seal ${short(f.info.seal)}`),
        h('span', { class: 'dim mono' }, f.info.label ?? ''),
        h('button', {
          onclick: () =>
            run('Remove key', async () => {
              await confirmIt('Remove from this device?', 'Only do this if you have the key file saved elsewhere. The key is not sent anywhere; it is just deleted here.', 'Remove', 'danger');
              forgetKey(f.info.keyHash);
              renderSavedKeys();
              return true;
            }),
        }, 'Remove'),
      ),
    ),
  );
}

/**
 * A new main key on `pick` ({ verifier, kind: 'falcon' | 'slh' }, from wallet.pickVerifier).
 * Falcon normally; SLH-DSA only when no Falcon verifier is trusted (after a Falcon freeze).
 */
function makeMainKey(pick) {
  if (pick.kind === 'falcon') {
    const kp = falcon.keygen();
    return { kind: 'falcon-512', signer: mainSigner(pick.verifier, kp), secret: kp.secretKey, publicKey: toHex(kp.publicKey) };
  }
  const seed = crypto.getRandomValues(new Uint8Array(48));
  const signer = slhSigner(pick.verifier, seed);
  return { kind: 'slh-dsa-sha2-128s', signer, secret: seed, publicKey: toHex(signer.publicKey), wipe: true };
}

/**
 * A new main key, locked into a key file for `seal`; the file is downloaded and optionally kept.
 * `made`: a key already made with makeMainKey; otherwise one is made on `pick`.
 */
async function newMainKeyFile(seal, backupKey, label, pick, made = null) {
  const slhNote = (made?.kind ?? (pick?.kind === 'slh' ? 'slh-dsa-sha2-128s' : 'falcon-512')) === 'slh-dsa-sha2-128s'
    ? ' No Falcon verifier is trusted right now, so this main key is an SLH-DSA key: it signs more slowly (a few seconds).'
    : '';
  const password = await askPassword('Choose a password for your main key file', {
    twice: true,
    note: `It locks the main key file. It is not sent anywhere and cannot be reset: if you forget it, use the backup code to recover.${slhNote}`,
  });
  made ??= await busy('Making your main key…', () => makeMainKey(pick));
  const { signer } = made;
  seal ??= await app.wallet.sealAddress(signer, { key: backupKey });
  const file = await busy('Locking the key file…', () =>
    lock(made.secret, password, {
      kind: made.kind,
      role: 'main',
      publicKey: made.publicKey,
      keyHash: signer.key.keyHash,
      verifier: signer.key.verifier,
      seal,
      chainId: String(app.chainId),
      backupKeyHash: backupKey.keyHash,
      backupVerifier: backupKey.verifier,
      label: label ?? new Date().toISOString().slice(0, 10),
    }),
  );
  if (made.wipe) made.secret.fill(0);
  const keep = h('input', { type: 'checkbox', checked: true });
  let downloaded = false;
  await dialog(
    'Save your main key file',
    [
      h('p', {}, 'Download the key file and keep a copy somewhere safe (a USB stick, a password manager). It is locked with your password.'),
      h('div', { class: 'row' }, h('button', { class: 'primary', onclick: () => ((downloaded = true), download(`quantum-boys-main-key-seal-${seal.slice(2, 10)}-key-${signer.key.keyHash.slice(2, 8)}.json`, file)) }, 'Download key file')),
      h('label', { class: 'row' }, keep, 'Also keep it on this device (still locked with the password)'),
    ],
    [{ label: 'Continue', value: true, cls: 'primary', check: () => { if (!downloaded) throw new Error('Download the key file first.'); } }],
  );
  if (keep.checked) saveKey(file);
  return { file, signer, seal };
}

async function openKey(file) {
  const info = file?.info;
  // A Falcon key made with the key tool (cli.js falcon-keygen), as the artist's is before the
  // launch: it names no chain and no Seal yet.
  if (info?.kind === 'falcon-512' && !info.role && !info.seal && !info.chainId) return openToolKey(file);
  const isFalcon = info?.kind === 'falcon-512';
  const isSlhMain = info?.kind === 'slh-dsa-sha2-128s' && info?.role === 'main';
  if (!isFalcon && !isSlhMain) throw new Error('That is not a Quantum Boys main key file.');
  if (info.chainId !== String(app.chainId)) throw new Error(`That key file is for chain ${info.chainId}; the wallet is on chain ${app.chainId}.`);
  const fileSeal = parseAddress(String(info.seal ?? ''));
  const password = await askPassword(`Password for the key of Seal ${short(fileSeal)}`);
  const secret = await busy('Opening the key file…', () => unlock(file, password));
  let signer;
  if (isFalcon) {
    signer = mainSigner(info.verifier ?? app.wallet.falconVerifier, { publicKey: fromHex(info.publicKey), secretKey: secret });
  } else {
    signer = await busy('Opening the key file…', () => slhSigner(info.verifier, secret));
    secret.fill(0);
  }
  if (signer.key.keyHash !== String(info.keyHash).toLowerCase()) throw new Error('The key file is damaged (its key does not match its public key).');
  // The Seal it names must be one the pinned factory made, or the one these keys make with it.
  const { seal } = await busy('Checking its Seal…', () => app.wallet.checkKeyFile(info, signer.key));
  Object.assign(app, { file, main: signer, mode: 'main', seal });
  await refresh();
  return true;
}

/**
 * A main key made with the key tool (the artist's, say, made before the launch so its public half
 * could go into it): asks its password and the backup code the key tool printed with the backup
 * key, works out the Seal both keys make with the pinned factory, and saves the main key as this
 * page's key file for that Seal. Then it is open like any other; if the Seal isn't made yet, the
 * page offers to make it, and whatever was sent to its address is there.
 */
async function openToolKey(file) {
  const info = file.info;
  const password = await askPassword('Password of the key you made with the key tool');
  const secret = await busy('Opening the key file…', () => unlock(file, password));
  const signer = mainSigner(app.wallet.falconVerifier, { publicKey: fromHex(info.publicKey), secretKey: secret });
  if (signer.key.keyHash !== String(info.keyHash).toLowerCase()) throw new Error('The key file is damaged (its key does not match its public key).');
  const backup = await askBackup(
    'This key was made with the key tool, so it names no Seal yet. Type the backup code the key tool printed with your backup key: your Seal follows from both keys.',
    null,
    app.wallet.slhVerifier,
  );
  const made = { kind: 'falcon-512', signer, secret, publicKey: info.publicKey };
  const { file: pageFile, seal } = await newMainKeyFile(null, backup.key, 'from the key tool', null, made);
  Object.assign(app, { file: pageFile, main: signer, mode: 'main', seal });
  await refresh();
  return true;
}

function lockKey() {
  Object.assign(app, { file: null, main: null, mode: null, seal: null, state: null });
  for (const id of ['seal', 'orders', 'safety']) $(id).hidden = true;
  $('keys-open').hidden = true;
  $('keys-closed').hidden = false;
  renderSavedKeys();
  log('main key forgotten');
}

/** "Use my backup code only": finds the Seal for a backup code, for the alarm and recovery. */
async function useBackupOnly() {
  const sealIn = h('input', { class: 'wide mono', placeholder: '0x… (leave empty to search for it)' });
  const code = h('textarea', { rows: 3, class: 'wide mono', autocomplete: 'off', spellcheck: 'false' });
  let keyHash;
  let given = null;
  setTimeout(() => code.focus(), 50);
  await dialog(
    'Use my backup code only',
    [
      h('p', {}, 'With only your backup code you can sound the alarm, make a watchtower alarm file, and start a recovery with a new main key file. Everyday actions need the main key.'),
      h('label', {}, 'Your Seal address, if you wrote it next to the code', sealIn),
      h('label', {}, 'Your backup code (84 characters; spaces and dashes are fine)', code),
    ],
    [
      CANCEL,
      {
        label: 'Find my Seal',
        value: true,
        cls: 'primary',
        check: () => {
          given = sealIn.value.trim() ? parseAddress(sealIn.value) : null;
          const seed = readBackupCode(code.value);
          keyHash = slhSigner(app.wallet.slhVerifier, seed).key.keyHash;
          seed.fill(0);
        },
      },
    ],
  );
  code.value = '';
  let seal = given;
  if (seal) {
    if (!(await app.chain.read(app.wallet.factory, 'isSeal', [seal]))) throw new Error(`${addr(seal)} is not a Quantum Boys Seal.`);
    const [, h2] = await app.chain.read(seal, 'backup');
    if (h2.toLowerCase() !== keyHash) throw new Error("That code is valid, but it is not this Seal's backup key.");
  } else {
    const r = await busy('Looking for your Seal…', () => app.wallet.findSealsByBackup(keyHash));
    if (!r.seals.length) {
      throw new Error(r.complete
        ? 'No Seal was made with this backup code. If your Seal changed to it later, type the Seal address.'
        : 'Could not find a Seal for this code: your node would not give every event. Type the Seal address.');
    }
    seal = r.seals[0];
    if (r.seals.length > 1) log(`this code is the backup key of ${r.seals.length} Seals; using ${addr(seal)}`, 'err');
  }
  Object.assign(app, { file: null, main: null, mode: 'backup', seal });
  log(`backup code checked: it is the backup key of Seal ${addr(seal)}`, 'ok');
  await refresh();
  return false;
}

// ------------------------------------------------------------------ making a Seal

async function makeNewKeys() {
  if (app.wallet.frozen.falcon || app.wallet.frozen.slh) {
    throw new Error("New Seals can't be made now: a launch verifier has been proved broken. Seals that exist can still get out (see the notice above).");
  }
  await confirmIt(
    'Make new keys',
    'This makes your two keys here in the browser: a main key (saved as a password-locked file) and a backup key (a code you write down). Then it can create your Seal, which costs gas.',
    'Start',
  );
  const seed = crypto.getRandomValues(new Uint8Array(48));
  const backup = await busy('Making your backup key…', () => backupSigner(app.wallet.slhVerifier, seed));
  const made = await busy('Making your main key…', () => makeMainKey({ kind: 'falcon', verifier: app.wallet.falconVerifier }));
  const seal = await app.wallet.sealAddress(made.signer, backup);
  await showNewBackupCode(backupCode(seed), seal);
  seed.fill(0);
  const { file, signer } = await newMainKeyFile(seal, backup.key, null, null, made);
  Object.assign(app, { file, main: signer, mode: 'main', seal });
  await refresh();
  await createSeal(backup);
  return true;
}

/** The holder picks how long main-key orders wait (7 days unless they change it). */
async function pickWait() {
  const days = h('input', { type: 'number', min: 3, max: 30, step: 1, value: 7, class: 'w90' });
  await dialog('How long should orders wait?', [
    h('p', { class: 'dim' }, 'Anything your main key signs alone waits this long before it runs. The wait is your time to spot an order you did not make and stop it with the alarm, so longer is safer. Shorter is handier if you trade often. Both keys together never wait. You can change it later.'),
    h('p', { class: 'dim' }, '3 days: you trade often and check daily. 7 days: the usual choice. 30 days: long-term storage.'),
    h('label', {}, 'Days (3 to 30)', days),
  ], [CANCEL, { label: 'Next', value: true, cls: 'primary', check: () => waitOf(days.value) }]);
  return waitOf(days.value);
}

async function createSeal(backup) {
  const wait = await pickWait();
  const cost = await costOf('createSeal');
  await confirmIt('Create your Seal', `Orders your main key signs alone will wait ${fmtDays(wait)}. Both keys sign, then your connected wallet sends it. It uses about ${mgas('createSeal')} gas (${cost}).`, 'Create my Seal');
  backup ??= await askBackup('Creating the Seal needs your backup key too.', app.file.info.backupKeyHash);
  const r = await busy('Both keys are signing (a few seconds), then confirm in your wallet…', () => app.wallet.createSeal(app.account, app.main, backup, wait));
  log(r.existed ? `Seal ${app.seal} already existed` : `Seal ${app.seal} created`, 'ok');
  await refresh();
  return true;
}

async function costOf(what) {
  try {
    const price = BigInt(await app.chain.rpc('eth_gasPrice'));
    return `about ${fmtEth(price * GAS[what]).slice(0, 8)} ETH at today's gas price`;
  } catch {
    return 'cost unknown';
  }
}

// ------------------------------------------------------------------ the Seal page

async function refresh() {
  if (!app.seal) return;
  const backupOnly = app.mode === 'backup';
  $('keys-closed').hidden = true;
  $('keys-open').hidden = false;
  $('key-mode').textContent = backupOnly
    ? `Backup code checked for Seal ${addr(app.seal)}. No main key is open: you can sound the alarm, make a watchtower alarm file, or start a recovery.`
    : `Main key open for Seal ${addr(app.seal)}.`;
  $('key-lock').textContent = backupOnly ? 'Done (forget this Seal on this page)' : 'Lock (forget the key until the password is entered again)';
  $('seal').hidden = false;
  $('seal-addr').textContent = addr(app.seal);
  const exists = await app.chain.read(app.wallet.factory, 'isSeal', [app.seal]);
  $('seal-create').hidden = exists;
  app.state = exists ? await app.wallet.state(app.seal) : null;
  for (const id of ['orders', 'safety']) $(id).hidden = !exists;
  renderStatus();
  if (exists) {
    renderSafety();
    await Promise.all([renderBoys(), renderOrders()]);
  } else $('boys').replaceChildren();
  $('boys-none').hidden = !exists || $('boys').children.length > 0;
}

function renderStatus() {
  const s = app.state;
  const tags = [];
  const notes = [];
  if (!s) tags.push(h('span', { class: 'status warn' }, 'not created yet'));
  else {
    tags.push(s.isProtected ? h('span', { class: 'status good' }, 'protected') : h('span', { class: 'status bad' }, 'main verifier not trusted'));
    if (!s.isProtected) {
      notes.push(h('p', { class: 'notice bad' }, "Your main key's verifier is not trusted (it was proved broken). Your main key can't act alone any more, and your Boys show as not sealed. Get out with both keys (New main key, below) or with a recovery: the page makes the new main key on a verifier that is still trusted."));
    }
    if (!s.backupTrusted) {
      notes.push(h('p', { class: 'notice bad' }, "Your backup key's verifier is not trusted (it was proved broken). The alarm and recovery can't work. Use both keys to change to a new backup key, once a trusted SLH-DSA verifier exists."));
    }
    if (s.locked) {
      tags.push(h('span', { class: 'status bad' }, 'locked down (alarm)'));
      notes.push(h('p', { class: 'notice bad' }, 'The backup key sounded the alarm. The main key can do nothing until a recovery replaces it, or both keys lift the lockdown (below).'));
    }
    const mine = app.main && S.sameKey(s.main, app.main.key);
    if (app.main && !mine) {
      const isNew = s.recovery && S.sameKey(s.recovery.newMain, app.main.key);
      notes.push(
        h('p', { class: 'notice' }, isNew
          ? `This key file is the new main key of a recovery that can finish after ${when(s.recovery.readyAt)}. Then press "Finish a recovery".`
          : 'This key file is not the main key of this Seal (any more). It cannot sign for it.'),
      );
    }
    if (s.recovery) {
      const ours = app.main && S.sameKey(s.recovery.newMain, app.main.key);
      tags.push(h('span', { class: 'status warn' }, `recovery waiting until ${when(s.recovery.readyAt)}`));
      if (!ours && mine && !s.locked) {
        notes.push(
          h('div', { class: 'notice bad' },
            h('p', {}, 'Someone with the backup key asked to replace your main key. If that was not you, stop it now: your main key signs, and it acts at once. Whoever did it has your backup code, so then use "Take back my Seal" (below).'),
            h('button', { class: 'danger', onclick: () => run('Stop recovery', stopRecovery) }, 'Stop this recovery'),
          ),
        );
      } else if (!ours && mine) {
        notes.push(
          h('div', { class: 'notice bad' },
            h('p', {}, `Someone with the backup key asked to replace your main key, and the Seal is locked down, so your main key alone cannot stop it. If that was not you, take your Seal back with both keys now, before ${when(s.recovery.readyAt)}.`),
            h('button', { class: 'danger', onclick: () => run('Take back my Seal', needAccount(takeBack)) }, 'Take back my Seal'),
          ),
        );
      } else if (app.mode === 'backup') {
        notes.push(h('p', { class: 'notice bad' }, `A recovery is waiting; it can finish after ${when(s.recovery.readyAt)}. If you did not start it, someone else has your backup code: start your own recovery now (it replaces theirs), and if you can get your main key file back, use "Take back my Seal".`));
      }
    }
  }
  $('seal-status').replaceChildren(...tags);
  $('seal-notices').replaceChildren(...notes);
  $('seal-facts').replaceChildren(
    ...(s
      ? [
          `Holds ${fmtEth(s.balance)} ETH · orders wait ${fmtDays(s.orderDelay)} · key epoch ${s.epoch} · next order number ${s.nonce}`,
          ...(app.main
            ? [
                ' · ',
                h('button', { onclick: () => run('Change the wait', changeWait) }, 'Change the wait…'),
                ' ',
                h('button', { onclick: () => run('Send ETH', sendEth) }, 'Send ETH from the Seal…'),
                ' ',
                h('button', { onclick: () => run('Collect sale money', claim) }, 'Collect money from sales'),
              ]
            : []),
        ]
      : []),
  );
}

/** The alarm and recovery panel: what can be done now, for the keys at hand. */
function renderSafety() {
  const s = app.state;
  const backupOnly = app.mode === 'backup';
  for (const id of ['main-safety', 'takeback-h', 'takeback-btn', 'takeback-p', 'change-h', 'change-row']) $(id).hidden = backupOnly;
  const note = $('alarm-state');
  if (!s.backupTrusted) {
    note.className = 'notice bad';
    note.textContent = "Your backup key's verifier is not trusted, so the alarm and recovery can't work.";
  } else if (s.lockedDown) {
    note.className = 'notice';
    note.textContent = 'The alarm is already sounded: the Seal is locked down. It can be sounded again only after both keys lift the lockdown, so a watchtower alarm file is useless until then.';
  }
  note.hidden = s.backupTrusted && !s.lockedDown;
  $('alarm-btn').disabled = s.lockedDown || !s.backupTrusted;
  $('tower-btn').disabled = s.lockedDown || !s.backupTrusted;
  $('recover-btn').disabled = !s.backupTrusted;
  $('cancelfile-btn').disabled = s.locked; // a cancel file can't work during a lockdown
}

async function tokenImage(id) {
  try {
    const uri = await app.chain.read(app.wallet.boys, 'tokenURI', [id]);
    const prefix = 'data:application/json;base64,';
    if (!uri.startsWith(prefix)) return {};
    const meta = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(uri.slice(prefix.length)), (c) => c.charCodeAt(0))));
    const image = typeof meta.image === 'string' && /^data:image\/(svg\+xml|png|gif|webp);base64,[A-Za-z0-9+/=]+$/.test(meta.image) ? meta.image : null;
    return { name: String(meta.name ?? `Boy #${id}`), image };
  } catch {
    return {};
  }
}

async function renderBoys() {
  const ids = await app.wallet.boysOf(app.seal);
  const [now, revealBlock] = await Promise.all([app.chain.now(), app.chain.read(app.wallet.boys, 'revealBlock')]);
  const s = app.state;
  const noKey = !app.main;
  const cards = await Promise.all(
    ids.map(async (id) => {
      const [{ name, image }, l] = await Promise.all([tokenImage(id), app.wallet.listing(id)]);
      // Our own listing, still standing: not past its end date, made at the Seal's current epoch.
      const standing = l.seller === app.seal && now <= l.expiry && l.sealEpoch === s.epoch;
      const problem = standing ? listingProblem(l, { now, revealBlock, sellerSeal: { epoch: s.epoch, isProtected: s.isProtected } }) : null;
      const deadBlind = standing && l.blind && revealBlock !== 0n;
      let note = null;
      if (standing && !problem) {
        note = h('div', { class: 'dim' }, `Listed for ${fmtEth(l.price)} ETH until ${when(l.expiry)}${l.blind ? '. Listed before the reveal: it ends for good once the reveal is scheduled.' : ''}`);
      } else if (deadBlind) {
        note = h('div', { class: 'notice bad' }, `Its listing (${fmtEth(l.price)} ETH) was made before the reveal and can never be bought now. To sell it, list it again.`);
      } else if (problem) {
        note = h('div', { class: 'notice' }, `Listed for ${fmtEth(l.price)} ETH, but nobody can buy it now: ${problem}.`);
      }
      return h(
        'div',
        { class: 'card' },
        image ? h('img', { src: image, alt: name }) : h('div', { class: 'dim' }, '(no picture)'),
        h('div', { class: 'name' }, name ?? `Boy #${id}`),
        note,
        h('div', { class: 'row' },
          h('button', { disabled: noKey, onclick: () => run(`Send Boy #${id}`, () => sendBoy(id)) }, 'Send…'),
          standing && !deadBlind
            ? h('button', { disabled: noKey, onclick: () => run(`End listing of Boy #${id}`, () => act(`End the listing of Boy #${id}`, [app.wallet.cancelListingCall(id)])) }, 'End listing')
            : h('button', { disabled: noKey, onclick: () => run(`List Boy #${id}`, () => listBoy(id)) }, 'Sell…'),
        ),
      );
    }),
  );
  $('boys').replaceChildren(...cards);
}

// ------------------------------------------------------------------ actions

/** What a call does, in words. Calls the wallet doesn't recognise are shown as raw calls. */
function describe(c) {
  const boys = app.wallet.boys;
  const target = c.target.toLowerCase();
  const value = BigInt(c.value ?? 0);
  const tryDecode = (sig) => {
    try {
      return decodeCall(sig, c.data);
    } catch {
      return null;
    }
  };
  let a;
  if (target === boys) {
    if ((a = tryDecode(S.SIG.safeTransferFrom))) return `Send Boy #${a[2]} to ${addr(a[1])}`;
    if ((a = tryDecode(S.SIG.list))) return `List Boy #${a[0]} for ${fmtEth(a[1])} ETH until ${when(a[2])}`;
    if ((a = tryDecode(S.SIG.cancelListing))) return `End the listing of Boy #${a[0]}`;
    if ((a = tryDecode(S.SIG.claimProceeds))) return 'Collect money from sales';
    if ((a = tryDecode(S.SIG.mint))) return `Mint ${a[1]} Boys into ${addr(a[0])}, paying ${fmtEth(value)} ETH`;
  }
  if (target === app.seal) {
    if ((a = tryDecode(S.SIG.setMain))) return `Change the main key (to key ${short(a[0][1])})`;
    if ((a = tryDecode(S.SIG.setBackup))) return `Change the backup key (to key ${short(a[0][1])})`;
    if (tryDecode(S.SIG.endLockdown)) return 'Lift the lockdown';
    if (tryDecode(S.SIG.cancelRecovery)) return 'Cancel the waiting recovery';
    if ((a = tryDecode(S.SIG.setOrderDelay))) return `Make orders wait ${fmtDays(a[0])}`;
  }
  if (c.data === '0x' || c.data?.length === 2) return `Send ${fmtEth(value)} ETH to ${addr(c.target)}`;
  return `Call ${addr(c.target)} with ${(c.data.length - 2) / 2} bytes of data${value ? `, sending ${fmtEth(value)} ETH` : ''} (not an action this wallet makes)`;
}

/** The Seal does `calls`: through the box (main key, the Seal's wait) or at once with both keys. */
async function act(what, calls) {
  if (!app.main) throw new Error('Open your main key first.');
  const s = app.state;
  const bothOnly = s.locked || !s.isProtected;
  const body = [
    h('p', {}, what),
    bothOnly
      ? h('p', { class: 'notice' }, s.locked
        ? 'The Seal is locked down, so only both keys together can act.'
        : "Your main key's verifier is not trusted, so only both keys together can act.")
      : h('p', { class: 'dim' }, `Through the box: your main key signs now, and anyone (you, or a helper) can run it ${fmtDays(s.orderDelay)} later. That wait is your time to stop a thief with the alarm. Uses about ${mgas('queue')} gas to queue.`),
    h('p', { class: 'dim' }, `Both keys: runs at once, but needs your backup code. Uses about ${mgas('executeWithBoth')} gas.`),
  ];
  const route = await dialog('How should your Seal do this?', body, [
    CANCEL,
    ...(bothOnly ? [] : [{ label: 'Main key, through the box', value: 'box' }]),
    { label: 'Both keys, now', value: 'both', cls: 'primary' },
  ]);
  if (route === 'box') {
    // The order is remembered (with its contents) once signed, before it is sent.
    const q = await busy('Your main key is signing, then confirm in your wallet…', () =>
      app.wallet.queue(app.account, app.seal, app.main, calls, undefined, { beforeSend: rememberOrder }),
    );
    log(`queued: ${what}; it can run after ${when(q.readyAt)}`, 'ok');
  } else {
    const backup = await askBackup('Both keys sign this action.');
    await busy('Both keys are signing (a few seconds), then confirm in your wallet…', () =>
      app.wallet.executeWithBoth(app.account, app.seal, app.main, backup, calls),
    );
    log(`done: ${what}`, 'ok');
  }
  await refresh();
  return false; // logged above
}

async function askAddress(title, text) {
  const input = h('input', { class: 'wide mono', placeholder: '0x…' });
  let out;
  setTimeout(() => input.focus(), 50);
  await dialog(title, [h('p', { class: 'dim' }, text), input], [
    CANCEL,
    { label: 'Next', value: true, cls: 'primary', check: () => { out = parseAddress(input.value); } },
  ]);
  return out;
}

async function sendBoy(id) {
  const to = await askAddress(`Send Boy #${id}`, 'To another Seal it stays sealed. To a plain wallet it is no longer sealed: then a single ordinary key (and in future a quantum computer) can move it.');
  const isSeal = await app.chain.read(app.wallet.factory, 'isSeal', [to]);
  if (!isSeal) {
    await confirmIt('This unseals the Boy', `${addr(to)} is not a Seal. Once there, Boy #${id} is no longer protected by post-quantum keys.`, 'Unseal and send', 'danger');
  }
  return act(`Send Boy #${id} to ${addr(to)}${isSeal ? ' (a Seal: it stays sealed)' : ' (a plain wallet: unsealed)'}`, [app.wallet.transferCall(app.seal, to, id)]);
}

/** Change how long main-key orders wait. */
async function changeWait() {
  const cur = app.state.orderDelay;
  const days = h('input', { type: 'number', min: 3, max: 30, step: 1, value: Math.min(30, Math.max(3, Math.round(Number(cur) / 86400))), class: 'w90' });
  await dialog('Change how long orders wait', [
    h('p', { class: 'dim' }, `Now: ${fmtDays(cur)}. Through the box, the change itself waits ${fmtDays(cur)} first, so nobody with your main key can shorten it quietly. With both keys it changes at once. Orders already waiting keep their time.`),
    h('label', {}, 'Days (3 to 30)', days),
  ], [CANCEL, { label: 'Next', value: true, cls: 'primary', check: () => waitOf(days.value) }]);
  const w = waitOf(days.value);
  return act(`Make orders wait ${fmtDays(w)}`, [{ target: app.seal, value: 0n, data: S.call.setOrderDelay(w) }]);
}

async function listBoy(id) {
  const price = h('input', { class: 'w110', placeholder: '0.1' });
  const days = h('input', { type: 'number', min: 1, max: 365, value: 14, class: 'w90' });
  await dialog(`Sell Boy #${id}`, [
    h('p', { class: 'dim' }, `A fixed-price listing in the Boys contract itself. The buyer pays exactly this: 90% comes to your Seal, and 10% is the collection's fee (half to the treasury, half to the artist). The listing ends if the Boy moves, at the end date, if you end it, or if your Seal changes a key or sounds the alarm. A listing made before the reveal ends for good once the reveal is scheduled. Through the box it starts after your wait (${fmtDays(app.state.orderDelay)}), so leave room in the end date.`),
    h('div', { class: 'row' }, h('label', {}, 'Price (ETH)', price), h('label', {}, 'Days it stays up', days)),
  ], [CANCEL, { label: 'Next', value: true, cls: 'primary', check: () => { if (parseEth(price.value) === 0n) throw new Error('The price must be more than 0.'); } }]);
  const expiry = (await app.chain.now()) + BigInt(Math.max(1, Number(days.value))) * 86400n;
  const p = parseEth(price.value);
  return act(`List Boy #${id} for ${fmtEth(p)} ETH until ${when(expiry)} (you get ${fmtEth(p - S.feeOf(p))} ETH after the 10% fee)`, [app.wallet.listCall(id, p, expiry)]);
}

async function sendEth() {
  const to = await askAddress('Send ETH from the Seal', 'Where to send it.');
  const amount = h('input', { class: 'w110', placeholder: '0.1' });
  await dialog('How much?', [h('label', {}, 'ETH', amount)], [CANCEL, { label: 'Next', value: true, cls: 'primary', check: () => parseEth(amount.value) }]);
  const value = parseEth(amount.value);
  return act(`Send ${fmtEth(value)} ETH to ${addr(to)}`, [{ target: to, value, data: '0x' }]);
}

async function claim() {
  const owed = await app.chain.read(app.wallet.boys, 'proceedsOf', [app.seal]);
  if (owed === 0n) return say('Nothing to collect', 'Sale money normally arrives in the Seal at once; this is only for payments that could not be delivered.').then(() => false);
  return act(`Collect ${fmtEth(owed)} ETH from sales`, [{ target: app.wallet.boys, value: 0n, data: S.call.claimProceeds() }]);
}

// ------------------------------------------------------------------ orders

// Orders made on this device, with their calls and terms, so they stay readable and runnable
// even if they were sent through another contract: { [order id]: { nonce, epoch, calls, terms } }.
const ordersKey = () => `qb.orders.${app.chainId}.${app.seal}`;
function myOrders() {
  const raw = JSON.parse(localStorage.getItem(ordersKey()) ?? '{}');
  if (Array.isArray(raw)) return Object.fromEntries(raw.map((id) => [id, {}])); // older pages kept the ids only
  return raw && typeof raw === 'object' ? raw : {};
}

function rememberOrder({ order, nonce, epoch, calls, terms }) {
  const all = myOrders();
  all[order] = {
    nonce: String(nonce),
    epoch: String(epoch),
    calls: calls.map((c) => ({ target: c.target.toLowerCase(), value: String(c.value ?? 0), data: c.data ?? '0x' })),
    terms: { deadline: String(terms.deadline), relayerFee: String(terms.relayerFee ?? 0), relayer: (terms.relayer ?? S.ZERO).toLowerCase(), minGas: String(terms.minGas ?? 0) },
  };
  localStorage.setItem(ordersKey(), JSON.stringify(all));
}

/** What this device stored, in the form wallet.orders() takes (it checks each against the order id). */
function knownOrders(mine) {
  const out = {};
  for (const [id, o] of Object.entries(mine)) {
    try {
      if (!o?.calls || !o?.terms) continue;
      out[id] = {
        epoch: BigInt(o.epoch),
        calls: o.calls.map((c) => ({ target: c.target, value: BigInt(c.value), data: c.data })),
        terms: { deadline: BigInt(o.terms.deadline), relayerFee: BigInt(o.terms.relayerFee), relayer: o.terms.relayer, minGas: BigInt(o.terms.minGas) },
      };
    } catch {
      // a damaged entry: the order is then read from the chain, or shown as unknown
    }
  }
  return out;
}

const NOT_CHECKED = 'Could not check for waiting orders: do not assume there are none.';

/** The waiting-orders panel. It fails closed: anything not checked is said, never shown as "none". */
async function renderOrders() {
  const err = $('orders-error');
  const stamp = () => new Date().toLocaleTimeString();
  let list;
  let now;
  const mine = myOrders();
  try {
    list = await app.wallet.orders(app.seal, { known: knownOrders(mine) });
    now = await app.chain.now();
  } catch (e) {
    log(`could not read orders: ${e.message}`, 'err');
    err.textContent = `${NOT_CHECKED} (${e.message})`;
    err.hidden = false;
    $('orders-checked').textContent = `Last check failed at ${stamp()}.`;
    $('order-list').replaceChildren();
    return;
  }
  if (list.problems.length) {
    for (const p of list.problems) log(`orders: ${p}`, 'err');
    err.textContent = `${NOT_CHECKED} Some could not be read: ${list.problems.slice(0, 2).join('; ')}${list.problems.length > 2 ? '; …' : ''}. Press "Check again", or try another node.`;
    err.hidden = false;
  } else err.hidden = true;
  $('orders-checked').textContent = `Last checked ${stamp()}.`;
  const shown = list.filter((o) => o.state !== 'gone');
  $('order-list').replaceChildren(
    ...(shown.length ? [] : [h('p', { class: 'dim' }, list.problems.length ? 'None found in what could be read.' : 'No orders waiting.')]),
    ...shown.map((o) => orderCard(o, !!mine[o.order], now)),
  );
}

function orderCard(o, known, now) {
  const fee = orderFee(o);
  const over = o.state === 'dead' || o.state === 'expired';
  const ready = o.readyAt !== undefined && now >= o.readyAt;
  const can = o.state === 'live' && ready && !o.blocked && !!o.calls;
  const payee = fee.payee ? addr(fee.payee) : 'whoever queued it';
  let stateLine;
  if (o.state === 'live') stateLine = h('p', { class: 'dim' }, ready ? 'Ready to run.' : `Can run after ${when(o.readyAt)}.`);
  else if (o.state === 'unknown') stateLine = h('p', { class: 'notice bad' }, `Waiting, and what it does is unknown. It can run after ${when(o.readyAt)}. Sound the alarm unless you made it.`);
  else if (o.state === 'error') stateLine = h('p', { class: 'notice bad' }, `Could not read this order (${o.error}). Treat it as waiting: sound the alarm unless you made it.`);
  else if (o.state === 'expired') stateLine = h('p', { class: 'dim' }, 'Expired: its last day to run has passed. It can never run.');
  else stateLine = h('p', { class: 'dim' }, 'Dead: a key changed or the alarm sounded since it was signed. It can never run.');
  return h(
    'div',
    { class: `order${known || over ? '' : ' unknown'}` },
    known ? null : over ? h('p', { class: 'dim' }, 'Not made on this device.') : h('p', { class: 'notice bad' }, 'Not made on this device. If you did not make it, your main key is in the wrong hands: sound the alarm.'),
    ...(o.calls
      ? o.calls.length
        ? o.calls.map((c) => h('p', {}, describe(c)))
        : [h('p', {}, 'It makes no calls.')]
      : [h('p', {}, 'Could not read what this order does.')]),
    stateLine,
    o.blocked ? h('p', { class: 'dim' }, `It cannot run while ${o.blocked}.`) : null,
    fee.known
      ? fee.warn
        ? h('p', { class: 'notice bad' }, `Fee: ${fmtEth(fee.fee)} ETH, paid from your Seal to ${payee} (who queued it) when it runs.`)
        : h('p', { class: 'dim' }, 'Fee: none.')
      : o.state === 'error'
        ? null
        : h('p', { class: 'notice bad' }, `Fee: unknown. Any fee is paid from your Seal to ${payee} (who queued it) when it runs.`),
    h('p', { class: 'dim' }, [
      `Queued by ${fee.payee ? addr(fee.payee) : 'unknown'}`,
      ` · named sender: ${fee.known ? (fee.relayer ? addr(fee.relayer) : 'anyone') : 'unknown'}`,
      ` · last day to run: ${fee.deadline !== null ? when(fee.deadline) : 'unknown'}`,
    ].join('')),
    h('div', { class: 'row' },
      h('button', { disabled: !can, onclick: () => run('Run order', () => runOrder(o, known)) }, 'Run it'),
      h('button', {
        disabled: !app.main || over || !app.state?.isProtected,
        onclick: () => run('Tear up order', () => busy('Your main key is signing…', () => app.wallet.cancelOrder(app.account, app.seal, app.main, o.order)).then(refresh).then(() => true)),
      }, 'Tear it up'),
    ),
  );
}

async function runOrder(o, known) {
  const fee = orderFee(o);
  if (!known && fee.fee) {
    await confirmIt(
      'This order pays a fee',
      `This order was not made on this device. When it runs, it pays ${fmtEth(fee.fee)} ETH from your Seal to ${addr(fee.payee)}. If you did not make it, do not run it: sound the alarm instead.`,
      'Run it anyway',
      'danger',
    );
  }
  if (!app.account && !(await connect())) throw new Error('Connect a wallet to pay the gas.');
  await busy('Confirm in your wallet…', () => app.wallet.run(app.account, o));
  await refresh();
  return true;
}

// ------------------------------------------------------------------ alarm and recovery

async function soundAlarm() {
  if (app.state.lockedDown) {
    return say('The alarm is already sounded', 'The Seal is already locked down. The alarm can be sounded again only after both keys lift the lockdown.').then(() => false);
  }
  await confirmIt('Sound the alarm?', 'Your backup key locks the Seal at once: waiting orders and listings die, and the main key can do nothing until a recovery replaces it or both keys lift the lockdown.', 'Sound the alarm', 'danger');
  const backup = await askBackup('The backup key signs the alarm.');
  await busy('Your backup key is signing (a few seconds), then confirm in your wallet…', () => app.wallet.lockdown(app.account, app.seal, backup));
  await refresh();
  return true;
}

async function watchtowerFile() {
  if (app.state.lockedDown) {
    return say('Not now', 'The alarm is already sounded, so an alarm file made now would be useless. Make one after both keys lift the lockdown.').then(() => false);
  }
  const backup = await askBackup('The backup key signs an alarm now, to be sent later by your watchtower.');
  const a = await busy('Your backup key is signing (a few seconds)…', () => app.wallet.presignLockdown(app.seal, backup));
  download(`quantum-boys-alarm-${app.seal.slice(2, 10)}.json`, {
    what: 'A pre-signed alarm (lockdown) for a Quantum Boys Seal. Anyone can send it; all it does is lock the Seal down.',
    howToSend: 'Send a transaction from any account to `to` with `data` as its input (no ETH). It needs about 2.3M gas.',
    validWhile: `the Seal's key epoch is ${a.epoch}: once the alarm sounds (by anyone) or a key changes, it no longer works, and a new one is needed after the lockdown is lifted`,
    chainId: String(a.chainId),
    seal: a.seal,
    to: a.to,
    data: a.data,
  });
  return true;
}

async function cancelFile() {
  if (!app.main) throw new Error('Open your main key first.');
  if (app.state.locked) throw new Error('The Seal is locked down, so a recovery-cancel file could not work now. Use "Take back my Seal" (both keys).');
  const id = app.state.recoveryId;
  const c = await busy('Your main key is signing…', () => app.wallet.presignCancelRecovery(app.seal, app.main, id));
  download(`quantum-boys-recovery-cancel-${app.seal.slice(2, 10)}-${id}.json`, {
    what: `Stops recovery request number ${id} of a Quantum Boys Seal (the next one anyone starts), and no other: a second request is not covered. Anyone can send it; it only cancels that request.`,
    howToSend: 'Send a transaction from any account to `to` with `data` as its input (no ETH), while that request waits.',
    validWhile: `the Seal's key epoch is ${c.epoch} and it is NOT locked down. Whoever has the backup code can sound the alarm first; then this file fails, and only both keys together can stop the recovery.`,
    chainId: String(c.chainId),
    seal: c.seal,
    to: c.to,
    data: c.data,
  });
  return true;
}

async function stopRecovery() {
  if (app.state.locked) throw new Error('The Seal is locked down, so your main key alone cannot stop this recovery. Use "Take back my Seal" (both keys).');
  const id = app.state.recovery.id;
  const c = await busy('Your main key is signing…', () => app.wallet.presignCancelRecovery(app.seal, app.main, id));
  await busy('Confirm in your wallet…', () => app.chain.sendAndWait({ from: app.account, to: c.to, data: c.data }));
  await refresh();
  return true;
}

async function startRecovery() {
  const s = app.state;
  if (!s.backupTrusted) throw new Error("Your backup key's verifier is not trusted, so a recovery can't be started.");
  const alarmFirst = !s.lockedDown;
  await confirmIt(
    'Start a recovery',
    `${alarmFirst
      ? 'First your backup key sounds the alarm, so whoever may hold your main key can neither stop the recovery nor run orders. Your listings and waiting orders end too. Then it asks'
      : 'Your backup key asks'} to replace the main key with a new one made now. It can finish after 7 days. Use it when the main key is lost, its password forgotten, or it may be in the wrong hands.${alarmFirst ? ` Two transactions: about ${mgas('lockdown')} and ${mgas('startRecovery')} gas.` : ''}`,
    'Start',
  );
  const backup = await askBackup(alarmFirst ? 'The backup key signs the alarm, then the recovery request.' : 'The backup key signs the recovery request.');
  const pick = await busy('Checking which verifiers are trusted…', () => app.wallet.pickVerifier('main'));
  const { file, signer } = await newMainKeyFile(app.seal, s.backup, 'after recovery', pick);
  const r = await busy(
    alarmFirst
      ? 'Your backup key signs the alarm, then the recovery (a few seconds each). Confirm each in your wallet…'
      : 'Your backup key is signing (a few seconds), then confirm in your wallet…',
    () => app.wallet.recover(app.account, app.seal, backup, signer.key),
  );
  Object.assign(app, { file, main: signer, mode: 'main' });
  if (r.alarm) log('alarm sounded before the recovery', 'ok');
  log(`recovery ${r.id} started; finish it here with the new key file after 7 days`, 'ok');
  await refresh();
  return false;
}

async function finishRecovery() {
  const rec = app.state.recovery;
  if (!rec) throw new Error('No recovery is waiting.');
  if (!app.main || !S.sameKey(app.main.key, rec.newMain)) {
    throw new Error('Open the new main key file made when the recovery started.');
  }
  if ((await app.chain.now()) < rec.readyAt) throw new Error(`It can finish after ${when(rec.readyAt)}.`);
  let newBackup = null;
  if (rec.newBackup.verifier !== S.ZERO) {
    newBackup = await askBackup('The recovery also replaces the backup key: enter the NEW backup code.', rec.newBackup.keyHash, rec.newBackup.verifier);
  }
  await busy('Your new key is signing, then confirm in your wallet…', () => app.wallet.finishRecovery(app.account, app.seal, app.main, newBackup));
  await refresh();
  return true;
}

/**
 * Both keys at once: cancel any recovery, change to a new backup code, lift the lockdown. The
 * answer when the backup code may be in other hands (sounding the alarm first if needed).
 */
async function takeBack() {
  if (!app.main) throw new Error('Open your main key first.');
  const s = app.state;
  const alarmFirst = !s.lockedDown && s.backupTrusted;
  await dialog('Take back my Seal', [
    h('p', {}, 'Your main key and your backup code act together, at once: they cancel any waiting recovery, replace the backup code with a new one, and lift the lockdown.'),
    alarmFirst
      ? h('p', {}, 'First your backup key sounds the alarm. Then nobody holding just one of your old keys can get in the way: the alarm can only sound once, and a locked Seal takes no main-key orders. Your listings and waiting orders end.')
      : null,
    h('p', { class: 'notice' }, 'If you can, send this through a private transaction relay (many wallets offer a "private" or "protected" mode), so nobody watching can act before it lands.'),
    h('p', { class: 'dim' }, `Uses about ${mgas('takeBack')} gas${alarmFirst ? `, plus ${mgas('lockdown')} for the alarm` : ''}.`),
  ], [CANCEL, { label: 'Take it back', value: true, cls: 'danger' }]);
  const backup = await askBackup('Your current backup code signs, together with your main key.');
  const pick = await busy('Checking which verifiers are trusted…', () => app.wallet.pickVerifier('backup'));
  const seed = crypto.getRandomValues(new Uint8Array(48));
  const newBackup = await busy('Making the new backup key…', () => slhSigner(pick.verifier, seed));
  await showNewBackupCode(backupCode(seed), app.seal);
  seed.fill(0);
  const r = await busy(
    alarmFirst
      ? 'Sounding the alarm, then both keys sign (a few seconds each). Confirm each in your wallet…'
      : 'Both keys are signing (a few seconds), then confirm in your wallet…',
    () => app.wallet.takeBack(app.account, app.seal, app.main, backup, newBackup),
  );
  if (r.alarm) log('alarm sounded first', 'ok');
  log('Seal taken back: recovery cancelled, new backup code in place, lockdown lifted', 'ok');
  await refresh();
  return false;
}

async function liftLockdown() {
  if (!app.state.lockedDown) return say('Not locked down', 'The Seal is not in lockdown.').then(() => false);
  return act('Lift the lockdown', [{ target: app.seal, value: 0n, data: S.call.endLockdown() }]);
}

async function newBackupKey() {
  if (!app.main) throw new Error('Open your main key first.');
  await confirmIt('New backup key', 'Makes a new backup code. Once the change runs, the old code stops working. Your Seal does it as an action (through the box or with both keys).', 'Make it');
  const pick = await busy('Checking which verifiers are trusted…', () => app.wallet.pickVerifier('backup'));
  const seed = crypto.getRandomValues(new Uint8Array(48));
  const signer = await busy('Making the new backup key…', () => slhSigner(pick.verifier, seed));
  await showNewBackupCode(backupCode(seed), app.seal);
  seed.fill(0);
  const calls = await busy('The new backup key proves it is held (a few seconds)…', () => app.wallet.changeKeyCalls(app.seal, 'backup', signer));
  return act('Change the backup key to the new code you just wrote down', calls);
}

async function newMainKey() {
  if (!app.main) throw new Error('Open your main key first.');
  await confirmIt('New main key', 'Makes a new main key file. Once the change runs, the old key file stops working.', 'Make it');
  const pick = await busy('Checking which verifiers are trusted…', () => app.wallet.pickVerifier('main'));
  const { signer } = await newMainKeyFile(app.seal, app.state.backup, 'new main key', pick);
  const calls = await busy('The new main key proves it is held…', () => app.wallet.changeKeyCalls(app.seal, 'main', signer));
  log('new main key file saved; it takes over once the change runs', 'ok');
  return act('Change the main key to the new key file you just saved', calls);
}

// ------------------------------------------------------------------ getting Boys

async function renderMintFacts() {
  const w = app.wallet;
  const [start, end, total, max] = await Promise.all(['mintStart', 'mintEnd', 'totalMinted', 'MAX_SUPPLY'].map((n) => app.chain.read(w.boys, n)));
  const by = app.account ? await app.chain.read(w.boys, 'mintedBy', [app.account]) : 0n;
  $('mint-facts').textContent = `${fmtEth(w.price)} ETH each · ${total} of ${max} minted · sale ${when(start)} to ${when(end)} · your wallet has minted ${by} of 10`;
}

async function mint() {
  if (!app.state) throw new Error('Open your key and create your Seal first.');
  const n = Number($('mint-n').value);
  if (!(n >= 1 && n <= 10)) throw new Error('Mint 1 to 10.');
  await busy('Confirm in your wallet…', () => app.wallet.mint(app.account, app.seal, n));
  await Promise.all([refresh(), renderMintFacts()]);
  return true;
}

async function sealIn() {
  if (!app.state) throw new Error('Open your key and create your Seal first.');
  const id = Number($('sealin-id').value);
  const owner = await app.chain.read(app.wallet.boys, 'ownerOf', [id]);
  if (owner.toLowerCase() !== app.account.toLowerCase()) throw new Error(`Boy #${id} is not in your connected wallet.`);
  await busy('Confirm in your wallet…', () => app.wallet.sealBoy(app.account, app.seal, id));
  await refresh();
  return true;
}

async function lookUpListing() {
  const id = Number($('buy-id').value);
  if (!(Number.isInteger(id) && id >= 1 && id <= 512)) throw new Error('Type a Boy number from 1 to 512.');
  const l = await app.wallet.listing(id);
  const problem = await app.wallet.listingProblem(l);
  if (problem) {
    $('buy-info').replaceChildren(h('p', { class: 'dim' }, `Boy #${id} can't be bought: ${problem}.`));
    return false;
  }
  const sellerIsSeal = await app.chain.read(app.wallet.factory, 'isSeal', [l.seller]);
  // What the buyer sees is what gets paid: the wallet refuses if the listing changes in between.
  const shown = { seller: l.seller, price: l.price };
  const buy = async (to) => {
    await confirmIt(`Buy Boy #${id}`, `Pay ${fmtEth(shown.price)} ETH from your connected wallet to ${addr(shown.seller)}. Your wallet shows this same amount. The Boy goes to ${to === app.seal ? 'your Seal (sealed)' : 'your connected wallet (not sealed)'}.`, 'Buy');
    try {
      await busy('Confirm in your wallet…', () => app.wallet.buy(app.account, id, to, shown));
    } catch (e) {
      if (!e.listingChanged) throw e;
      const n = e.listingChanged;
      await say('The listing changed', n.seller === S.ZERO
        ? `Boy #${id} is no longer listed. Nothing was sent.`
        : `Since you looked, the listing of Boy #${id} changed: now ${fmtEth(n.price)} ETH from ${addr(n.seller)} (you saw ${fmtEth(shown.price)} ETH from ${addr(shown.seller)}). Nothing was sent. Look at the new listing before you buy.`);
      return lookUpListing();
    }
    $('buy-info').replaceChildren();
    await refresh();
    return true;
  };
  $('buy-info').replaceChildren(
    h('p', {}, `Boy #${id}: ${fmtEth(l.price)} ETH, from ${addr(l.seller)}${sellerIsSeal ? ' (a Seal)' : ''}, until ${when(l.expiry)}.`),
    h('p', { class: 'dim' }, `You pay exactly the price. ${fmtEth(S.feeOf(l.price))} ETH of it is the collection's 10% fee (half to the treasury, half to the artist); the seller gets the rest.`),
    ...(l.blind ? [h('p', { class: 'dim' }, 'Listed before the reveal. If the reveal is scheduled before your purchase lands, the purchase is refused (your money stays with you).')] : []),
    h('div', { class: 'row' },
      h('button', { class: 'primary', disabled: !app.state, onclick: () => run(`Buy Boy #${id}`, needAccount(() => buy(app.seal))) }, 'Buy into my Seal'),
      h('button', { onclick: () => run(`Buy Boy #${id}`, needAccount(() => buy(app.account.toLowerCase()))) }, 'Buy into my connected wallet'),
    ),
  );
  return false;
}

// ------------------------------------------------------------------ start

function provider() {
  const rpc = new URLSearchParams(location.search).get('rpc');
  if (rpc) {
    if (!/^http:\/\/(127\.0\.0\.1|localhost):\d{2,5}\/?$/.test(rpc)) throw new Error('?rpc= takes a node on this machine only, like http://127.0.0.1:8545');
    log(`using the node at ${rpc}; its first unlocked account sends`);
    return httpProvider(rpc);
  }
  return window.ethereum ?? null;
}

async function connect() {
  const accounts = await app.chain.requestAccounts();
  app.account = accounts[0]?.toLowerCase() ?? null;
  showAccount();
  if (app.wallet) await renderMintFacts();
  return !!app.account;
}

function showAccount() {
  $('acct').textContent = app.account ? addr(app.account) : '';
  $('connect').hidden = !!app.account;
}

/** Notices about the deployment itself: addresses taken from the node, frozen verifiers. */
function renderDeploymentNotes() {
  const w = app.wallet;
  const notes = [];
  if (!w.pinned) {
    notes.push(
      h('div', { class: 'notice' },
        h('p', {}, "This page was not built with this network's Quantum Boys addresses, so it took these from your node. Check them against the launch's plan.json (or what node cli.js check-launch prints) before you put Boys or ETH in a Seal: a lying node could point them elsewhere."),
        h('p', { class: 'mono' }, `Seal factory ${addr(w.factory)}`),
        h('p', { class: 'mono' }, `Seal template ${addr(w.implementation)}`),
        h('p', { class: 'mono' }, `Verifier registry ${addr(w.registry)}`),
      ),
    );
  }
  if (w.frozen.falcon) {
    notes.push(h('p', { class: 'notice bad' }, "The launch Falcon verifier has been proved broken (frozen). Main keys on it can't act alone any more, and no new Seals can be made. Seals on it can still get out: with both keys (New main key), or with a recovery. The page makes the new main key on a verifier that is still trusted."));
  }
  if (w.frozen.slh) {
    notes.push(h('p', { class: 'notice bad' }, "The launch SLH-DSA verifier has been proved broken (frozen). Backup codes on it can't sound the alarm or start a recovery, and no new Seals can be made. With both keys, change to a new backup key once a trusted SLH-DSA verifier exists."));
  }
  $('dep-notes').replaceChildren(...notes);
}

async function useDeployment(dep) {
  app.dep = dep;
  app.wallet = await busy('Checking the deployment…', () => new SealWallet(app.chain, dep).load());
  $('setup').hidden = true;
  $('keys').hidden = false;
  $('get').hidden = false;
  renderDeploymentNotes();
  renderSavedKeys();
  await renderMintFacts();
  const w = app.wallet;
  log(`QuantumBoys at ${addr(w.boys)}; ${w.pinned ? 'factory, template and registry match the ones built in' : 'factory, template and registry taken from the node (not checked)'}`, w.pinned ? 'ok' : 'err');
  if (w.frozen.falcon || w.frozen.slh) log('a launch verifier is frozen (proved broken): see the notice', 'err');
}

async function start() {
  const p = provider();
  if (!p) {
    $('nowallet').hidden = false;
    $('connect').disabled = true;
    return;
  }
  app.chain = new Chain(p);
  if (p === window.ethereum) {
    p.on?.('accountsChanged', () => location.reload());
    p.on?.('chainChanged', () => location.reload());
  }
  app.chainId = await app.chain.chainId();
  $('net').textContent = DEPLOYMENTS[app.chainId]?.name ?? `chain ${app.chainId}`;
  app.account = (await app.chain.accounts())[0]?.toLowerCase() ?? null;
  showAccount();

  const custom = JSON.parse(localStorage.getItem(`qb.deployment.${app.chainId}`) ?? 'null');
  const dep = DEPLOYMENTS[app.chainId] ?? custom;
  if (dep) await useDeployment(dep);
  else $('setup').hidden = false;
}

function on(id, label, fn) {
  $(id).addEventListener('click', () => run(label, fn));
}

const needAccount = (fn) => async () => {
  if (!app.account && !(await connect())) throw new Error('Connect a wallet to pay the gas.');
  return fn();
};

on('connect', 'Connect', connect);
on('cfg-use', 'Use deployment', async () => {
  const dep = {};
  for (const [k, id] of [['boys', 'cfg-boys'], ['falconVerifier', 'cfg-falcon'], ['slhVerifier', 'cfg-slh']]) {
    try {
      dep[k] = parseAddress($(id).value);
    } catch (e) {
      throw new Error(`${k}: ${e.message}`);
    }
  }
  await useDeployment(dep);
  localStorage.setItem(`qb.deployment.${app.chainId}`, JSON.stringify(dep));
  return false;
});
on('key-new', 'Make new keys', needAccount(makeNewKeys));
on('key-open', 'Open key file', async () => {
  $('key-file').value = '';
  $('key-file').click();
  return false;
});
$('key-file').addEventListener('change', () =>
  run('Open key file', async () => {
    const f = $('key-file').files[0];
    if (!f) return false;
    if (f.size > 100_000) throw new Error('That file is too big to be a key file.');
    return openKey(JSON.parse(await f.text()));
  }),
);
on('key-backup-only', 'Backup code only', useBackupOnly);
on('key-lock', 'Lock', async () => (lockKey(), false));
on('seal-create-btn', 'Create Seal', needAccount(() => createSeal()));
on('mint-btn', 'Mint', needAccount(mint));
on('sealin-btn', 'Seal a Boy', needAccount(sealIn));
on('buy-look', 'Look up listing', lookUpListing);
on('orders-refresh', 'Check orders', async () => (await renderOrders(), false));
on('alarm-btn', 'Alarm', needAccount(soundAlarm));
on('tower-btn', 'Watchtower file', watchtowerFile);
on('recover-btn', 'Start recovery', needAccount(startRecovery));
on('finish-btn', 'Finish recovery', needAccount(finishRecovery));
on('cancelfile-btn', 'Recovery-cancel file', cancelFile);
on('unlock-both-btn', 'Lift lockdown', needAccount(liftLockdown));
on('takeback-btn', 'Take back my Seal', needAccount(takeBack));
on('newbackup-btn', 'New backup key', needAccount(newBackupKey));
on('newmain-btn', 'New main key', needAccount(newMainKey));

start().catch((e) => {
  console.error(e);
  log(e.message ?? String(e), 'err');
});
