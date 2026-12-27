/* pkrtrckr — client app.
 * Everything a user enters is encrypted here (AES-256-GCM) before it is sent.
 * Key derivation: PBKDF2-SHA256(passphrase, salt, iter) -> HKDF -> { auth key (sent), enc key (never leaves) }.
 */
'use strict';
(() => {

const API = 'api/index.php';
const IDLE_MS = 15 * 60 * 1000;
const PAGE = 20;
const DEFAULT_ITER = 600000;
const LISTS = { locations: 'Locations', games: 'Games', stakes: 'Cash stakes', buyins: 'Tournament buy-ins' };

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const te = new TextEncoder(), td = new TextDecoder();

const S = {
  name: '', key: null, auth: '', salt: '', iter: DEFAULT_ITER, mk: null, // mk: PBKDF2 output, kept in memory only so fingerprint unlock can be set up
  entries: [],            // [{id, d:{t,at,loc,game,stakes,hu,min,res}}] sorted newest first
  prefs: null,
  view: 'add', page: 0, type: 'cash', sign: 1, editId: 0,
  bdDim: 'stakes',
  cal: { mode: 'month', y: null, mo: 0, sel: null },
};

/* ================= utils ================= */
function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function b64(buf) { const a = new Uint8Array(buf); let s = ''; for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000)); return btoa(s); }
function unb64(s) { const b = atob(s); const a = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a; }
function hex(buf) { return [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, '0')).join(''); }
function pad(n) { return String(n).padStart(2, '0'); }
function localISO(d) { return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`; }
function parseAt(s) { const m = /^(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d):(\d\d))?/.exec(s || ''); return m ? new Date(+m[1], m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0)) : new Date(NaN); }
function store(k, v) { try { v == null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch (e) { /* private mode */ } }
function load(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
function toast(msg) { const t = $('#toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('show'), 2200); }
function busy(msg) { $('#busyMsg').textContent = msg || ''; $('#busy').hidden = !msg; }

/* money / numbers */
function cur() { return (S.prefs && S.prefs.currency) || 'EUR'; }
const nfCache = {};
function nf(opts) { const k = cur() + JSON.stringify(opts); return nfCache[k] || (nfCache[k] = new Intl.NumberFormat(undefined, { style: 'currency', currency: cur(), ...opts })); }
function money(n, signed = true) {
  const frac = Math.abs(n) < 100 && Math.round(n) !== n ? 2 : 0;
  return nf({ minimumFractionDigits: frac, maximumFractionDigits: frac, signDisplay: signed ? 'exceptZero' : 'auto' }).format(n).replace('-', '−');
}
function moneyShort(n) { return nf({ notation: 'compact', maximumFractionDigits: 1, signDisplay: 'auto' }).format(n).replace('-', '−'); }
function curSymbol() { return (nf({}).formatToParts(0).find(p => p.type === 'currency') || {}).value || cur(); }
function cls(n) { return n > 0 ? 'pos' : n < 0 ? 'neg' : ''; }
function hrs(min) { return (min / 60).toLocaleString(undefined, { maximumFractionDigits: 1 }); }
function hm(min) { const h = Math.floor(min / 60), m = min % 60; return h ? (m ? `${h}h ${m}m` : `${h}h`) : `${m}m`; }
function dateLabel(d, withYear) {
  const now = new Date();
  return d.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short', ...((withYear || d.getFullYear() !== now.getFullYear()) ? { year: 'numeric' } : {}) });
}
/* "1/2" -> 2, "€0.5/€1" -> 1, "2/5/10" -> 5, "NL200" -> 2 */
function bigBlind(st) {
  if (!st) return null;
  const s = String(st).replace(/[^\d./a-z]/gi, '');
  const parts = s.split('/').map(x => parseFloat(x.replace(/[a-z]/gi, ''))).filter(x => !isNaN(x));
  if (parts.length >= 2 && parts[1] > 0) return parts[1];
  const nl = /^(?:nl|pl|fl|plo)(\d+(?:\.\d+)?)$/i.exec(s);
  if (nl) return parseFloat(nl[1]) / 100;
  return null;
}
/* "100" -> 100, "50+5" -> 55, "€109" -> 109 */
function buyinAmount(st) {
  if (!st) return null;
  const parts = String(st).replace(/[^\d.+]/g, '').split('+').map(parseFloat).filter(x => !isNaN(x));
  return parts.length ? parts.reduce((a, b) => a + b, 0) : null;
}

/* ================= crypto ================= */
async function deriveKeys(pass, saltB64, iter) {
  const base = await crypto.subtle.importKey('raw', te.encode(pass.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(saltB64), iterations: iter }, base, 256);
  return { ...(await keysFromBits(bits)), bits };
}
async function keysFromBits(bits) {
  const hk = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveBits', 'deriveKey']);
  const zero = new Uint8Array(32);
  const auth = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: zero, info: te.encode('pkrtrckr auth v1') }, hk, 256);
  const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: zero, info: te.encode('pkrtrckr enc v1') }, hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  return { auth: hex(auth), key };
}

/* ---------- fingerprint unlock (WebAuthn + PRF) ----------
 * The phone's fingerprint/face authenticator produces a secret (PRF output) only after the
 * user verifies. That secret encrypts the master key, stored only on this device. Nothing
 * changes on the server: unlocking just recovers the same keys the passphrase would give. */
const BIO = 'pkr.bio';
const BIO_UNSUPPORTED = 'This browser can’t use fingerprint unlock for encrypted data. Try the latest Chrome on Android or Safari on iOS 18+.';
function bioGet() { try { const v = JSON.parse(load(BIO) || 'null'); return v && v.v === 1 ? v : null; } catch (e) { return null; } }
function bioSet(v) { store(BIO, v ? JSON.stringify(v) : null); }
function b64u(buf) { return b64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function unb64u(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); return unb64(s + '==='.slice((s.length + 3) % 4)); }
let bioOk = null;
async function bioAvailable() {
  if (bioOk !== null) return bioOk;
  bioOk = false;
  try {
    if (!window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials) return false;
    if (!(await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable())) return false;
    if (PublicKeyCredential.getClientCapabilities) {
      const c = await PublicKeyCredential.getClientCapabilities();
      if (c && c['extension:prf'] === false) return false;
    }
    bioOk = true;
  } catch (e) { /* unsupported */ }
  return bioOk;
}
async function bioWrapKey(prfOut) {
  const hk = await crypto.subtle.importKey('raw', prfOut, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: te.encode('pkrtrckr device unlock v1') }, hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function bioEval(credId, prfSalt) {
  const a = await navigator.credentials.get({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)), rpId: location.hostname, timeout: 60000,
    allowCredentials: [{ type: 'public-key', id: credId }], userVerification: 'required',
    extensions: { prf: { eval: { first: prfSalt } } },
  } });
  const r = a && a.getClientExtensionResults().prf;
  if (!r || !r.results || !r.results.first) throw new Error(BIO_UNSUPPORTED);
  return r.results.first;
}
async function bioEnable() {
  if (!S.mk) throw new Error('Sign in with your passphrase first.');
  const prfSalt = crypto.getRandomValues(new Uint8Array(32));
  const cred = await navigator.credentials.create({ publicKey: {
    rp: { name: 'pkrtrckr', id: location.hostname },
    user: { id: crypto.getRandomValues(new Uint8Array(16)), name: S.name, displayName: S.name },
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
    attestation: 'none', timeout: 60000,
    extensions: { prf: { eval: { first: prfSalt } } },
  } });
  const ext = cred.getClientExtensionResults().prf || {};
  if (ext.enabled === false) throw new Error(BIO_UNSUPPORTED);
  // Some phones only evaluate PRF when signing in, so ask for the fingerprint once more if needed.
  const out = (ext.results && ext.results.first) || await bioEval(new Uint8Array(cred.rawId), prfSalt);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode('pkrtrckr:bio:' + S.name) },
    await bioWrapKey(out), te.encode(JSON.stringify({ mk: b64(S.mk), salt: S.salt, iter: S.iter })));
  bioSet({ v: 1, name: S.name, cred: b64u(cred.rawId), prf: b64(prfSalt), iv: b64(iv), ct: b64(ct) });
}
function bioError(ex) {
  if (ex && (ex.name === 'NotAllowedError' || ex.name === 'AbortError')) return 'Fingerprint cancelled.';
  if (ex && ex.name === 'InvalidStateError') return 'This device already has a fingerprint key for pkrtrckr. Try again.';
  return (ex && ex.message) || 'Fingerprint unlock failed.';
}
async function bioUnlock() {
  const b = bioGet(); if (!b) return;
  const err = $('#authErr'); err.textContent = '';
  let out;
  try { out = await bioEval(unb64u(b.cred), unb64(b.prf)); }
  catch (ex) { err.textContent = bioError(ex) + ' You can also sign in with your passphrase.'; return; }
  busy('Unlocking…');
  try {
    let pt;
    try {
      pt = JSON.parse(td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(b.iv), additionalData: te.encode('pkrtrckr:bio:' + b.name) }, await bioWrapKey(out), unb64(b.ct))));
    } catch (x) { throw Object.assign(new Error('stale'), { stale: true }); }
    const bits = unb64(pt.mk).buffer;
    const k = await keysFromBits(bits);
    let offline = false;
    try { await api('login', { username: b.name, auth: k.auth }); }
    catch (x) {
      if (x.offline && loadCache(b.name)) offline = true;
      else { if (/wrong name or passphrase/i.test(x.message)) x.stale = true; throw x; }
    }
    Object.assign(S, { name: b.name, key: k.key, auth: k.auth, salt: pt.salt, iter: pt.iter, mk: bits });
    try { if (offline) await loadOffline(b.name); else await loadData(); }
    catch (x) { S.key = null; S.auth = ''; S.mk = null; throw x; }
    store('pkr.name', b.name);
    enterApp();
    if (offline) toast('Offline — changes will sync when you’re back online');
  } catch (ex) {
    if (ex.stale) { bioSet(null); renderBio(); err.textContent = 'Fingerprint unlock no longer works for this account. Sign in with your passphrase and turn it on again in Settings.'; }
    else err.textContent = ex.message;
  } finally { busy(); }
}
function renderBio() {
  const b = bioGet();
  const show = !!b && authMode === 'login';
  $('#bioBtn').hidden = $('#bioOr').hidden = !show;
  $('#authBtn').classList.toggle('primary', !show); // one main button at a time
  if (b) $('#bioName').textContent = b.name;
}
async function renderBioSettings() {
  const ok = await bioAvailable(); const b = bioGet();
  $('#bioSection').hidden = !ok && !b;
  const on = !!b && b.name === S.name;
  $('#bioStatus').textContent = on ? 'On for this device.' : b ? `Set up for “${b.name}” on this device. Turning it on here replaces that.` : 'Unlock pkrtrckr with your fingerprint (or face) on this device instead of typing your passphrase.';
  $('#bioToggle').textContent = on ? 'Turn off' : 'Turn on';
  $('#bioToggle').classList.toggle('primary', !on);
}
async function bioOffer() {
  // After a passphrase sign-in, offer fingerprint unlock once per device.
  const card = $('#bioCard');
  card.hidden = true;
  if (bioGet() || load('pkr.bioAsked') || !(await bioAvailable())) return;
  card.hidden = false;
}
async function bioTurnOn(fromCard) {
  try {
    await bioEnable();
    toast('Fingerprint unlock is on');
    $('#bioCard').hidden = true;
  } catch (ex) {
    const m = bioError(ex);
    if (fromCard) { $('#bioCardErr').textContent = m; } else { $('#setErr').textContent = m; }
  }
  renderBioSettings();
}
async function seal(obj, kind) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode('pkrtrckr:' + kind) }, S.key, te.encode(JSON.stringify(obj)));
  return { iv: b64(iv), ct: b64(ct) };
}
async function open(box, kind) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv), additionalData: te.encode('pkrtrckr:' + kind) }, S.key, unb64(box.ct));
  return JSON.parse(td.decode(pt));
}

/* ================= api ================= */
class NetErr extends Error {
  constructor() { super('You’re offline. Check your connection.'); this.offline = true; }
}
async function api(action, body = {}, retried = false) {
  let r;
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 15000); // weak signal: give up and treat as offline
  try {
    r = await fetch(`${API}?a=${action}`, {
      method: 'POST', credentials: 'same-origin', signal: ctl.signal,
      headers: { 'Content-Type': 'application/json', 'X-Pkr': '1' },
      body: JSON.stringify(body),
    });
  } catch (e) { setOnline(false); throw new NetErr(); }
  finally { clearTimeout(t); }
  setOnline(true);
  let data = {};
  try { data = await r.json(); } catch (e) { /* non-JSON */ }
  if (r.status === 401 && S.key && !['login', 'prelogin', 'logout', 'delete_account'].includes(action)) {
    // The server session can lapse (phone asleep, or unlocked while offline): sign back in quietly once.
    if (!retried && S.auth) {
      try { await api('login', { username: S.name, auth: S.auth }, true); return await api(action, body, true); }
      catch (x) { if (x.offline) throw x; }
    }
    lock('You were signed out. Sign in again.'); throw new Error('Signed out');
  }
  if (!r.ok) throw new Error(data.error || `Server error (${r.status})`);
  return data;
}

/* ================= auth ================= */
let authMode = 'login';
function setAuthMode(m) {
  authMode = m;
  $$('#authTabs button').forEach(b => b.setAttribute('aria-selected', String(b.dataset.mode === m)));
  $('#authPass2Wrap').hidden = $('#signupNote').hidden = m !== 'signup';
  $('#authPass').autocomplete = m === 'signup' ? 'new-password' : 'current-password';
  $('#authBtn').textContent = m === 'signup' ? 'Create account' : 'Sign in';
  $('#authErr').textContent = '';
  renderBio();
}
async function onAuth(e) {
  e.preventDefault();
  const err = $('#authErr'); err.textContent = '';
  const name = $('#authName').value.trim().toLowerCase();
  const pass = $('#authPass').value;
  if (!/^[a-z0-9._-]{3,32}$/.test(name)) { err.textContent = 'Name must be 3–32 characters: letters, numbers, dot, dash or underscore.'; return; }
  if (!crypto || !crypto.subtle) { err.textContent = 'This browser can’t encrypt. Use an up-to-date browser over HTTPS.'; return; }
  if (authMode === 'signup') {
    if (pass.length < 10) { err.textContent = 'Use a passphrase of at least 10 characters.'; return; }
    if (pass !== $('#authPass2').value) { err.textContent = 'The passphrases don’t match.'; return; }
  } else if (!pass) { err.textContent = 'Enter your passphrase.'; return; }
  $('#authBtn').disabled = true;
  busy(authMode === 'signup' ? 'Creating your encryption key…' : 'Unlocking…');
  try {
    let salt, iter, offline = false;
    if (authMode === 'signup') {
      salt = b64(crypto.getRandomValues(new Uint8Array(16))); iter = DEFAULT_ITER;
    } else {
      try { const p = await api('prelogin', { username: name }); salt = p.salt; iter = p.iter; }
      catch (x) {
        if (!x.offline) throw x;
        const c = loadCache(name);
        if (!c) throw new Error(`You’re offline, and this device has no saved copy for “${name}” yet. Sign in once with a connection first.`);
        salt = c.salt; iter = c.iter; offline = true;
      }
    }
    const k = await deriveKeys(pass, salt, iter);
    if (!offline) {
      try { await api(authMode, { username: name, auth: k.auth, salt, iter }); }
      catch (x) {
        if (!x.offline) throw x;
        if (authMode === 'signup') throw new Error('Creating an account needs a connection.');
        if (!loadCache(name)) throw new Error(`You’re offline, and this device has no saved copy for “${name}” yet.`);
        offline = true;
      }
    }
    Object.assign(S, { name, key: k.key, auth: k.auth, salt, iter, mk: k.bits });
    try { if (offline) await loadOffline(name); else await loadData(); }
    catch (x) { S.key = null; S.auth = ''; S.mk = null; throw x; }
    store('pkr.name', name);
    $('#authPass').value = $('#authPass2').value = '';
    enterApp();
    bioOffer();
    if (authMode === 'signup') toast('Account created');
    if (offline) toast('Offline — changes will sync when you’re back online');
  } catch (ex) {
    err.textContent = ex.offline && authMode === 'signup' ? 'Creating an account needs a connection.' : ex.message;
  } finally {
    busy(); $('#authBtn').disabled = false;
  }
}
function lock(msg) {
  S.key = null; S.auth = ''; S.mk = null; S.entries = []; S.prefs = null; S.editId = 0;
  S.boxes = new Map(); S.prefsBox = null; S.offlineSession = false; Q = [];
  renderSync();
  $('#bioCard').hidden = true;
  $('#app').hidden = true; $('#auth').hidden = false;
  if ($('#settings').open) $('#settings').close();
  setAuthMode('login');
  $('#authName').value = S.name || load('pkr.name') || '';
  $('#authErr').textContent = msg || '';
  renderBio();
  if (bioGet()) $('#bioBtn').focus(); // don't pop the keyboard when a fingerprint will do
  else ($('#authName').value ? $('#authPass') : $('#authName')).focus();
}
let idleT, lastPing = 0;
function activity() {
  if (!S.key) return;
  clearTimeout(idleT);
  idleT = setTimeout(() => { api('logout').catch(() => {}); lock('Signed out after 15 minutes of inactivity.'); }, IDLE_MS);
  // keep the server session alive while the user is active
  if (Date.now() - lastPing > 5 * 60 * 1000) { lastPing = Date.now(); api('ping').catch(() => {}); }
}

/* ================= data ================= */
function defaultPrefs() {
  return { v: 1, currency: 'EUR', lists: { locations: [], games: ["NL Hold'em", 'PLO'], stakes: [], buyins: [] }, type: 'cash' };
}
/* ---------- offline support ----------
 * This device keeps the same encrypted blobs the server has (plus the KDF salt), so the app
 * can unlock and show everything without a connection. Changes made offline wait in a queue
 * of encrypted operations and are sent in order when the connection comes back. */
let Q = [];                         // pending ops: {t:'save'|'delete'|'prefs', id?, iv?, ct?}
S.boxes = new Map();                // entry id -> {iv, ct}; negative ids = not yet on the server
S.prefsBox = null;
S.online = navigator.onLine !== false;
const CK = n => 'pkr.cache.' + n, QK = n => 'pkr.queue.' + n;
function loadCache(name) { try { const c = JSON.parse(load(CK(name)) || 'null'); return c && c.v === 1 ? c : null; } catch (e) { return null; } }
function saveCache() {
  if (!S.name || !S.key) return;
  store(CK(S.name), JSON.stringify({ v: 1, salt: S.salt, iter: S.iter, at: Date.now(), prefs: S.prefsBox,
    entries: [...S.boxes].map(([id, b]) => ({ id, iv: b.iv, ct: b.ct })) }));
}
function loadQueue(name) { try { const q = JSON.parse(load(QK(name)) || '[]'); return Array.isArray(q) ? q : []; } catch (e) { return []; } }
function saveQueue() { if (S.name) store(QK(S.name), Q.length ? JSON.stringify(Q) : null); renderSync(); }
function forgetDevice(name) { store(CK(name), null); store(QK(name), null); }
function tmpId() { return -(Date.now() * 100 + Math.floor(Math.random() * 100)); }
function withQueue(entries, prefsBox) {
  const list = entries.map(e => ({ id: e.id, iv: e.iv, ct: e.ct }));
  for (const op of Q) {
    const i = list.findIndex(e => e.id === op.id);
    if (op.t === 'save') { const e = { id: op.id, iv: op.iv, ct: op.ct }; if (i >= 0) list[i] = e; else list.push(e); }
    else if (op.t === 'delete') { if (i >= 0) list.splice(i, 1); }
    else if (op.t === 'prefs') prefsBox = { iv: op.iv, ct: op.ct };
  }
  return { list, prefsBox };
}
async function applyBoxes(prefsBox, list) {
  S.prefsBox = prefsBox || null;
  S.boxes = new Map(list.map(e => [e.id, { iv: e.iv, ct: e.ct }]));
  S.prefs = prefsBox ? { ...defaultPrefs(), ...(await open(prefsBox, 'prefs')) } : defaultPrefs();
  for (const k of Object.keys(LISTS)) if (!Array.isArray(S.prefs.lists[k])) S.prefs.lists[k] = [];
  const out = [];
  let bad = 0;
  for (const e of list) {
    try { out.push({ id: e.id, d: await open(e, 'entry') }); } catch (x) { bad++; }
  }
  if (bad) toast(`${bad} session(s) couldn’t be decrypted`);
  S.entries = out; sortEntries();
}
async function loadData() {
  const data = await api('data');
  $('#adminLinkWrap').hidden = !data.admin;
  Q = loadQueue(S.name);
  const { list, prefsBox } = withQueue(data.entries, data.prefs); // keep changes made offline
  await applyBoxes(prefsBox, list);
  S.offlineSession = false;
  saveCache();
  if (!prefsBox) await savePrefs();
  flush();
}
async function loadOffline(name) {
  const c = loadCache(name);
  if (!c) throw new Error('Nothing is saved on this device yet. Sign in once with a connection.');
  Q = loadQueue(name);
  const { list, prefsBox } = withQueue(c.entries || [], c.prefs);
  const probe = prefsBox || list[0];
  if (!probe) throw new Error('Nothing is saved on this device yet. Sign in once with a connection.');
  // AES-GCM refuses a wrong key, so this doubles as the passphrase check.
  try { await open(probe, prefsBox ? 'prefs' : 'entry'); } catch (e) { throw new Error('Wrong passphrase.'); }
  await applyBoxes(prefsBox, list);
  S.offlineSession = true;
  renderSync();
}
function enqueue(op) {
  // At most one pending op per session (and one for prefs); later edits replace earlier ones.
  if (op.t === 'prefs') Q = Q.filter(o => o.t !== 'prefs');
  if (op.t === 'save') { const i = Q.findIndex(o => o.t === 'save' && o.id === op.id); if (i >= 0) { Q[i] = op; saveQueue(); return; } }
  if (op.t === 'delete') { Q = Q.filter(o => !(o.t === 'save' && o.id === op.id)); if (op.id < 0) { saveQueue(); return; } }
  Q.push(op); saveQueue();
}
function remap(tmp, id) {
  const e = S.entries.find(x => x.id === tmp); if (e) e.id = id;
  const b = S.boxes.get(tmp); if (b) { S.boxes.delete(tmp); S.boxes.set(id, b); }
  for (const o of Q) if (o.id === tmp) o.id = id;
  if (S.editId === tmp) S.editId = id;
}
let prefsSeq = 0;
let flushing = null, flushT;
async function flushNow() { await flush(); if (Q.length && S.online && S.key) await flush(); } // also catches a flush that was already finishing
function flushSoon(ms = 300) { clearTimeout(flushT); flushT = setTimeout(() => flush(), ms); }
function flush() {
  if (flushing) return flushing;
  if (!S.key || !Q.length) { renderSync(); return Promise.resolve(); }
  flushing = (async () => {
    renderSync(true);
    let sent = 0;
    try {
      while (Q.length && S.key) {
        const op = Q[0];
        try {
          if (op.t === 'save') { const r = await api('save', { iv: op.iv, ct: op.ct, id: op.id > 0 ? op.id : undefined }); if (op.id < 0) remap(op.id, r.id); }
          else if (op.t === 'delete') await api('delete', { id: op.id });
          else if (op.t === 'prefs') await api('prefs', { iv: op.iv, ct: op.ct });
        } catch (x) {
          if (x.offline || !S.key) throw x;
          toast(`One change couldn’t be synced: ${x.message}`); // drop it rather than block the queue forever
        }
        if (Q[0] === op) Q.shift();
        sent++; saveQueue();
      }
      saveCache();
      if (sent && S.offlineSession) { S.offlineSession = false; toast('Back online — changes synced'); refresh(); }
    } catch (x) { /* still offline: try again later */ }
    finally { flushing = null; renderSync(); }
  })();
  return flushing;
}
async function refresh() {
  // Pick up changes made on other devices once we're back online.
  try {
    await loadData();
    if (S.view === 'list') renderList(); else if (S.view === 'stats') renderStats(); else if (!S.editId) renderRecent();
  } catch (e) { /* stay on the local copy */ }
}
function setOnline(v) {
  if (S.online === v) return;
  S.online = v; renderSync();
  if (v && S.key) { if (Q.length) flushSoon(); else if (S.offlineSession) refresh(); }
}
function renderSync(busyNow) {
  const el = $('#syncBadge'); if (!el) return;
  const n = Q.length;
  if (!S.key || (S.online && !n)) { el.hidden = true; return; }
  el.hidden = false;
  el.classList.toggle('off', !S.online);
  el.textContent = !S.online ? (n ? `Offline · ${n} to sync` : 'Offline') : (busyNow || flushing ? `Syncing ${n}…` : `${n} to sync`);
}
const idOrder = id => (id < 0 ? 1e15 - id : id);
function sortEntries() { S.entries.sort((a, b) => (b.d.at || '').localeCompare(a.d.at || '') || idOrder(b.id) - idOrder(a.id)); }
let prefsT;
function savePrefs(later) {
  clearTimeout(prefsT);
  const n = ++prefsSeq; // if two saves overlap, only the newest may win
  const go = async () => { const box = await seal(S.prefs, 'prefs'); if (n !== prefsSeq) return; S.prefsBox = box; enqueue({ t: 'prefs', ...box }); saveCache(); await flushNow(); };
  // No debounce: the encrypted change is queued on this device straight away, so closing the app can't lose it.
  if (later) { go().catch(e => toast(e.message)); return Promise.resolve(); }
  return go();
}
function listKey(kind) { return kind === 'stakes' && S.type === 'tourney' ? 'buyins' : kind; }
function bump(list, val) {
  if (!val) return false;
  const arr = S.prefs.lists[list]; const i = arr.indexOf(val);
  if (i === 0) return false;
  if (i > 0) arr.splice(i, 1);
  arr.unshift(val); return true;
}

/* ================= app shell ================= */
function enterApp() {
  $('#auth').hidden = true; $('#app').hidden = false;
  $('#curSym').textContent = curSymbol();
  S.type = S.prefs.type === 'tourney' ? 'tourney' : 'cash';
  resetForm();
  go('add');
  activity.at = Date.now();
  activity();
}
function go(view) {
  S.view = view;
  $$('.view').forEach(v => v.hidden = v.dataset.view !== view);
  $$('.tabs button').forEach(b => b.dataset.go === view ? b.setAttribute('aria-current', 'page') : b.removeAttribute('aria-current'));
  if (view === 'list') renderList();
  if (view === 'stats') renderStats();
  if (view === 'add') renderRecent();
  if (view === 'odds') renderOdds();
  window.scrollTo(0, 0);
}

/* ================= odds =================
 * The calculators come from abaxly.com in a sandboxed frame. The frame is a different site, so the
 * browser keeps it apart from this page: it can't read the decrypted data, the key or the login.
 * We only accept two kinds of message, and only from that frame: its height, and "the user is active". */
const ODDS_ORIGIN = 'https://abaxly.com';
const ODDS_GAMES = ['poker-odds', 'plo-odds', 'plo5-odds', 'plo8-odds', 'plo58-odds'];
function oddsGame() { return ODDS_GAMES.includes(S.prefs.oddsGame) ? S.prefs.oddsGame : 'poker-odds'; }
function oddsSrc(game) {
  // Pass this app's colours so the calculator matches it (light or dark, whichever is showing).
  const cs = getComputedStyle(document.documentElement);
  const q = new URLSearchParams({ theme: cs.colorScheme.includes('light') ? 'light' : 'dark' });
  const vars = { accent: '--accent', ink: '--accent-ink', surface: '--surface', surface2: '--surface-2', line: '--line', text: '--text', text2: '--text-2', muted: '--muted' };
  for (const [k, v] of Object.entries(vars)) {
    const hex = cs.getPropertyValue(v).trim().replace('#', '');
    if (/^[0-9a-f]{6}$/i.test(hex)) q.set(k, hex);
  }
  return `${ODDS_ORIGIN}/embed/${game}/?${q}`;
}
function renderOdds(force) {
  const game = oddsGame(), box = $('#oddsFrame');
  $$('#oddsGames button').forEach(b => b.setAttribute('aria-checked', String(b.dataset.game === game)));
  const offline = navigator.onLine === false;
  $('#oddsOffline').hidden = !offline;
  let f = box.querySelector('iframe');
  const src = oddsSrc(game);
  if (f && f.dataset.src === src && !force) return;
  if (offline && !f) return;
  box.textContent = '';
  f = document.createElement('iframe');
  f.title = 'Poker odds calculator';
  f.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox');
  f.referrerPolicy = 'no-referrer';
  f.dataset.src = src;
  f.src = src;
  box.appendChild(f);
}
function setOddsGame(game) {
  if (!ODDS_GAMES.includes(game) || game === oddsGame()) return;
  S.prefs.oddsGame = game; savePrefs(true);
  renderOdds();
}
window.addEventListener('message', e => {
  if (e.origin !== ODDS_ORIGIN || !e.data || typeof e.data !== 'object') return;
  const f = $('#oddsFrame iframe');
  if (!f || e.source !== f.contentWindow) return;
  if (e.data.type === 'abaxly:height') {
    const h = Math.round(Number(e.data.height));
    if (h > 100 && h < 6000) f.style.height = h + 'px';
  } else if (e.data.type === 'abaxly:active' && S.key) {
    activity.at = Date.now(); activity();
  }
});

/* ================= entry form ================= */
function setType(t) {
  S.type = t;
  $$('#typeSeg button').forEach(b => b.setAttribute('aria-checked', String(b.dataset.type === t)));
  $('#stakesLabel').textContent = t === 'tourney' ? 'Buy-in' : 'Stakes';
  $('#stakesNew').placeholder = t === 'tourney' ? 'e.g. 100 or 50+5' : 'e.g. 1/2 or 2/5';
  $('#stakesCombo .add-btn').setAttribute('aria-label', t === 'tourney' ? 'Add buy-in' : 'Add stakes');
  toggleAdd($('#stakesCombo'), false);
  // Cash stakes and tournament buy-ins are separate lists: never carry the other format's value over.
  fillSelect('stakes', '');
}
function setSign(s) { S.sign = s; $$('#pmSeg button').forEach(b => b.setAttribute('aria-checked', String(+b.dataset.sign === s))); }
const SELECTS = { locations: '#fLocation', games: '#fGame', stakes: '#fStakes' };
function fillSelect(kind, keep) {
  const sel = $(SELECTS[kind]); const list = S.prefs.lists[listKey(kind)];
  const cur = keep !== undefined ? keep : sel.value;
  const vals = [...list];
  if (cur && !vals.includes(cur)) vals.unshift(cur); // editing an entry whose value was removed from the list
  const noun = { locations: 'a location', games: 'a game', stakes: S.type === 'tourney' ? 'a buy-in' : 'stakes' }[kind];
  sel.innerHTML = vals.length
    ? vals.map(v => `<option>${esc(v)}</option>`).join('')
    : `<option value="" disabled selected>Tap + to add ${noun}</option>`;
  if (cur && vals.includes(cur)) sel.value = cur;
  else if (vals.length) sel.value = vals[0];
}
function toggleAdd(combo, show) {
  const row = $('.add-row', combo), btn = $('.add-btn', combo);
  const on = show ?? row.hidden;
  row.hidden = !on; btn.setAttribute('aria-expanded', String(on));
  if (on) $('input', row).focus();
}
function addToList(combo) {
  const kind = combo.dataset.list; const inp = $('.add-row input', combo);
  const v = inp.value.trim().replace(/\s+/g, ' ');
  if (!v) { inp.focus(); return; }
  const lk = listKey(kind);
  const existing = S.prefs.lists[lk].find(x => x.toLowerCase() === v.toLowerCase());
  bump(lk, existing || v);
  savePrefs(true);
  fillSelect(kind, existing || v);
  inp.value = ''; toggleAdd(combo, false);
}
function minutesHint() { const m = parseInt($('#fMinutes').value, 10); $('#minHint').innerHTML = m > 0 ? `= ${hm(m)}` : '&nbsp;'; }
function whenSummary() {
  const v = $('#fWhen').value; const d = parseAt(v);
  const now = new Date();
  $('#whenSummary').textContent = isNaN(d) ? '' : (Math.abs(now - d) < 5 * 60000 ? 'Now' : `${dateLabel(d)} ${pad(d.getHours())}:${pad(d.getMinutes())}`);
}
function resetForm() {
  S.editId = 0;
  $('#formTitle').textContent = 'New session';
  $('#saveBtn').textContent = 'Save session';
  $('#cancelEdit').hidden = $('#deleteEntry').hidden = true;
  setType(S.type);
  ['locations', 'games', 'stakes'].forEach(k => fillSelect(k, ''));
  $('#fHU').checked = false;
  $('#fGrade').value = ''; gradeShow();
  $('#fMinutes').value = ''; $('#fAmount').value = ''; setSign(1);
  $('#fNote').value = ''; noteInput();
  $('#fWhen').value = localISO(new Date());
  $('.more').open = false;
  $('#formErr').textContent = '';
  $$('.combo').forEach(c => toggleAdd(c, false));
  minutesHint(); whenSummary();
}
function editEntry(id) {
  const e = S.entries.find(x => x.id === id); if (!e) return;
  go('add');
  const d = e.d;
  S.editId = id;
  $('#formTitle').textContent = 'Edit session';
  $('#saveBtn').textContent = 'Save changes';
  $('#cancelEdit').hidden = $('#deleteEntry').hidden = false;
  setType(d.t === 'tourney' ? 'tourney' : 'cash');
  fillSelect('locations', d.loc); fillSelect('games', d.game); fillSelect('stakes', d.stakes);
  $('#fHU').checked = !!d.hu;
  $('#fGrade').value = GRADES.includes(d.grade) ? d.grade : ''; gradeShow();
  $('#fMinutes').value = d.min; setSign(d.res < 0 ? -1 : 1); $('#fAmount').value = Math.abs(d.res);
  $('#fWhen').value = d.at; $('.more').open = true;
  $('#fNote').value = d.note || ''; noteInput();
  minutesHint(); whenSummary();
  $('#recentBox').innerHTML = '';
}
async function onSave(e) {
  e.preventDefault();
  const err = $('#formErr'); err.textContent = '';
  const d = {
    t: S.type,
    at: $('#fWhen').value || localISO(new Date()),
    loc: $('#fLocation').value, game: $('#fGame').value, stakes: $('#fStakes').value,
    hu: $('#fHU').checked,
    ...(GRADES.includes($('#fGrade').value) ? { grade: $('#fGrade').value } : {}),
    min: parseInt($('#fMinutes').value, 10),
    res: Math.round(S.sign * parseFloat(String($('#fAmount').value).replace(',', '.')) * 100) / 100,
  };
  const note = $('#fNote').value.trim().slice(0, 2000);
  if (note) d.note = note;
  const label = S.type === 'tourney' ? 'buy-in' : 'stakes';
  if (!d.loc) return void (err.textContent = 'Add a location with +.');
  if (!d.game) return void (err.textContent = 'Add a game with +.');
  if (!d.stakes) return void (err.textContent = `Add ${label} with +.`);
  if (!(d.min > 0 && d.min <= 5000)) return void (err.textContent = 'Enter the duration in minutes.');
  if (isNaN(d.res)) return void (err.textContent = 'Enter the result (0 for break-even).');
  if (Object.is(d.res, -0)) d.res = 0;
  if (isNaN(parseAt(d.at))) return void (err.textContent = 'Check the date and time.');
  $('#saveBtn').disabled = true;
  try {
    const box = await seal(d, 'entry');
    const id = S.editId || tmpId();
    S.boxes.set(id, box);
    const ex = S.entries.find(x => x.id === id);
    if (ex) ex.d = d; else S.entries.push({ id, d });
    sortEntries();
    const op = { t: 'save', id, ...box };
    enqueue(op); saveCache();
    await flushNow();
    const queued = Q.includes(op);
    let changed = false;
    changed = bump('locations', d.loc) || changed;
    changed = bump('games', d.game) || changed;
    changed = bump(d.t === 'tourney' ? 'buyins' : 'stakes', d.stakes) || changed;
    if (S.prefs.type !== d.t) { S.prefs.type = d.t; changed = true; }
    if (changed) savePrefs(true);
    toast(`${S.editId ? 'Updated' : 'Saved'}${queued ? ' offline' : ''} · ${money(d.res)}`);
    const wasEdit = !!S.editId;
    resetForm();
    if (wasEdit) go('list'); else renderRecent();
  } catch (ex) { err.textContent = ex.message; }
  finally { $('#saveBtn').disabled = false; }
}
async function onDelete() {
  if (!S.editId || !confirm('Delete this session?')) return;
  try {
    const id = S.editId;
    S.entries = S.entries.filter(x => x.id !== id);
    S.boxes.delete(id);
    enqueue({ t: 'delete', id }); saveCache();
    await flushNow();
    resetForm(); toast(Q.some(o => o.id === id) ? 'Deleted offline · will sync' : 'Session deleted'); go('list');
  } catch (ex) { $('#formErr').textContent = ex.message; }
}

/* ================= list ================= */
function sessItem(e) {
  const d = e.d; const at = parseAt(d.at);
  return `<li><button class="sess" data-id="${e.id}" type="button">
    <span class="l1">${esc(d.loc)}${d.hu ? '<span class="badge hu">HU</span>' : ''}${d.t === 'tourney' ? '<span class="badge">MTT</span>' : ''}${GRADES.includes(d.grade) ? `<span class="badge grade g${d.grade}" title="Game rating ${d.grade}">${d.grade}</span>` : ''}</span>
    <span class="amt ${cls(d.res)}">${money(d.res)}<small>${hm(d.min)}</small></span>
    <span class="l2">${esc(dateLabel(at))} · ${esc(d.game)} · ${esc(d.stakes)}</span>
    ${d.note ? `<span class="l3"><svg viewBox="0 0 16 16" width="12" height="12" aria-hidden="true"><path d="M3 2.5h10v8l-3 3H3z M10 13.5v-3h3" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/></svg><span>${esc(d.note.replace(/\s+/g, ' '))}</span></span>` : ''}
  </button></li>`;
}
function noteInput() {
  const el = $('#fNote'), n = el.value.length;
  el.style.height = 'auto'; el.style.height = Math.min(320, el.scrollHeight + 2) + 'px'; // grow with the text
  $('#noteCount').textContent = n > 1700 ? `${n} / 2000` : '';
}
const GRADES = ['A', 'B', 'C', 'D'];
const GRADE_LABEL = { A: 'A · best game', B: 'B · OK, unfocused', C: 'C · sub-optimal', D: 'D · tilted' };
function gradeShow() {
  const v = $('#fGrade').value, el = $('#gradeShow');
  el.textContent = v || '–'; el.dataset.g = v;
}
function matches(d, q) {
  return [d.loc, d.game, d.stakes, d.note, d.t === 'tourney' ? 'tournament mtt' : 'cash', d.hu ? 'hu heads-up' : '', d.grade ? `rating ${d.grade} grade ${d.grade}`.toLowerCase() : '']
    .some(v => v && v.toLowerCase().includes(q));
}
function renderList() {
  const q = $('#listSearch').value.trim().toLowerCase();
  const all = S.entries.length;
  const list = q ? S.entries.filter(e => matches(e.d, q)) : S.entries;
  const n = list.length;
  const pages = Math.max(1, Math.ceil(n / PAGE));
  S.page = Math.min(Math.max(0, S.page), pages - 1);
  const slice = list.slice(S.page * PAGE, S.page * PAGE + PAGE);
  $('#listSearch').hidden = !all;
  $('#listCount').textContent = !all ? '' : q ? `${n} of ${all}` : `${all} total`;
  $('#sessionList').innerHTML = n ? slice.map(sessItem).join('')
    : q ? '<li class="empty">No sessions match your search.</li>'
    : '<li class="empty">No sessions yet. Add your first one from the Add tab.</li>';
  $('#pager').hidden = n <= PAGE;
  $('#pageInfo').textContent = `${S.page * PAGE + 1}–${Math.min(n, S.page * PAGE + PAGE)} of ${n}`;
  $('#prevPage').disabled = S.page === 0;
  $('#nextPage').disabled = S.page >= pages - 1;
}
function renderRecent() {
  if (S.editId) return;
  const r = S.entries.slice(0, 3);
  $('#recentBox').innerHTML = r.length ? `<h3>Recent</h3><ul class="sessions">${r.map(sessItem).join('')}</ul>` : '';
}

/* ================= stats ================= */
const FILTER_IDS = ['flPeriod', 'flType', 'flGame', 'flStakes', 'flLocation', 'flHU'];
function uniq(key) { return [...new Set(S.entries.map(e => e.d[key]).filter(Boolean))].sort((a, b) => a.localeCompare(b, undefined, { numeric: true })); }
function fillFilter(id, all, vals) {
  const sel = $('#' + id); const v = sel.value;
  sel.innerHTML = `<option value="">${all}</option>` + vals.map(x => `<option>${esc(x)}</option>`).join('');
  sel.value = vals.includes(v) ? v : '';
}
function getFiltered() {
  const f = Object.fromEntries(FILTER_IDS.map(id => [id, $('#' + id).value]));
  const now = new Date(); let from = null, to = null;
  const day = 864e5;
  switch (f.flPeriod) {
    case '30': case '90': case '365': from = new Date(now - (+f.flPeriod) * day); break;
    case 'ytd': from = new Date(now.getFullYear(), 0, 1); break;
    case 'lastyear': from = new Date(now.getFullYear() - 1, 0, 1); to = new Date(now.getFullYear(), 0, 1); break;
    case 'custom': {
      const a = $('#flFrom').value, b = $('#flTo').value;
      if (a) from = parseAt(a); if (b) { to = parseAt(b); to = new Date(to.getTime() + day); }
    }
  }
  return S.entries.filter(({ d }) => {
    if (f.flType && d.t !== f.flType) return false;
    if (f.flGame && d.game !== f.flGame) return false;
    if (f.flStakes && d.stakes !== f.flStakes) return false;
    if (f.flLocation && d.loc !== f.flLocation) return false;
    if (f.flHU === 'hu' && !d.hu) return false;
    if (f.flHU === 'ring' && d.hu) return false;
    if (from || to) { const t = parseAt(d.at); if (from && t < from) return false; if (to && t >= to) return false; }
    return true;
  }).map(e => e.d).sort((a, b) => a.at.localeCompare(b.at));
}
function agg(list) {
  const n = list.length, net = list.reduce((s, d) => s + d.res, 0), min = list.reduce((s, d) => s + d.min, 0);
  return { n, net, min, hourly: min ? net / (min / 60) : 0 };
}
function renderStats() {
  const t = $('#flType').value;
  fillFilter('flGame', 'All games', uniq('game'));
  fillFilter('flStakes', t === 'tourney' ? 'All buy-ins' : t === 'cash' ? 'All stakes' : 'All stakes / buy-ins',
    [...new Set(S.entries.filter(e => !t || e.d.t === t).map(e => e.d.stakes))].sort((a, b) => a.localeCompare(b, undefined, { numeric: true })));
  fillFilter('flLocation', 'All locations', uniq('loc'));
  $('#customRange').hidden = $('#flPeriod').value !== 'custom';
  FILTER_IDS.forEach(id => $('#' + id).classList.toggle('on', !!$('#' + id).value && $('#' + id).value !== 'all'));

  const L = getFiltered();
  const body = $('#statsBody');
  if (!S.entries.length) { body.innerHTML = '<div class="empty">Add a few sessions and your stats will appear here.</div>'; return; }
  if (!L.length) { body.innerHTML = '<div class="empty">No sessions match these filters.</div>'; return; }

  const A = agg(L);
  const wins = L.filter(d => d.res > 0).length;
  const best = L.reduce((m, d) => d.res > m.res ? d : m, L[0]);
  const worst = L.reduce((m, d) => d.res < m.res ? d : m, L[0]);
  // bb/hour over cash sessions whose stakes parse
  const cashBB = L.filter(d => d.t !== 'tourney').map(d => ({ d, bb: bigBlind(d.stakes) })).filter(x => x.bb);
  const bbMin = cashBB.reduce((s, x) => s + x.d.min, 0);
  const bbHr = bbMin ? cashBB.reduce((s, x) => s + x.d.res / x.bb, 0) / (bbMin / 60) : null;
  // ROI over tournaments whose buy-in parses (result is net, so ROI = net / buy-ins)
  const tour = L.filter(d => d.t === 'tourney').map(d => ({ d, bi: buyinAmount(d.stakes) })).filter(x => x.bi);
  const biSum = tour.reduce((s, x) => s + x.bi, 0);
  const roi = biSum ? tour.reduce((s, x) => s + x.d.res, 0) / biSum : null;

  const tile = (k, v, s, c = '') => `<div class="tile"><div class="k">${k}</div><div class="v ${c}">${v}</div>${s ? `<div class="s">${s}</div>` : ''}</div>`;
  const span = `${dateLabel(parseAt(L[0].at), true)} – ${dateLabel(parseAt(L[L.length - 1].at), true)}`;
  body.innerHTML = `
    <div class="hero"><div class="k">Net result</div><div class="v ${cls(A.net)}">${money(A.net)}</div>
      <div class="sub">${money(A.hourly)} per hour · ${hrs(A.min)} h · ${A.n} session${A.n === 1 ? '' : 's'}</div></div>
    <div class="tiles">
      ${tile('Hourly', money(A.hourly), 'net ÷ hours', cls(A.hourly))}
      ${tile('Hours played', hrs(A.min), `avg ${hm(Math.round(A.min / A.n))} / session`)}
      ${tile('Winning sessions', Math.round(wins / A.n * 100) + '%', `${wins} of ${A.n}`)}
      ${tile('Avg per session', money(A.net / A.n), '', cls(A.net))}
      ${bbHr !== null ? tile('Big blinds / hour', (bbHr > 0 ? '+' : '') + bbHr.toLocaleString(undefined, { maximumFractionDigits: 1 }).replace('-', '−') + ' bb', `${cashBB.length} cash session${cashBB.length === 1 ? '' : 's'}`, cls(bbHr)) : ''}
      ${roi !== null ? tile('Tournament ROI', (roi > 0 ? '+' : '') + (roi * 100).toFixed(0).replace('-', '−') + '%', `${tour.length} tournament${tour.length === 1 ? '' : 's'}`, cls(roi)) : ''}
      ${tile('Best session', money(best.res), esc(dateLabel(parseAt(best.at))), cls(best.res))}
      ${tile('Worst session', money(worst.res), esc(dateLabel(parseAt(worst.at))), cls(worst.res))}
    </div>
    <div class="card"><h3>Cumulative result</h3><p class="cap">${esc(span)}</p><div class="chart" id="chCum"></div></div>
    <div class="card"><h3 id="perTitle">Results by month</h3><p class="cap">Net per period. Tap a bar for details.</p><div class="chart" id="chPer"></div>
      <div class="legend"><span><i class="lg-pos"></i>Won</span><span><i class="lg-neg"></i>Lost</span></div></div>
    <div class="card" id="calCard">
      <div class="cal-head"><h3>Calendar</h3>
        <div class="seg compact" id="calMode" role="radiogroup" aria-label="Calendar view"><button type="button" role="radio" data-m="month">Month</button><button type="button" role="radio" data-m="year">Year</button></div></div>
      <div class="cal-nav"><button type="button" class="icon-btn" id="calPrev" aria-label="Previous">‹</button><div><div id="calTitle"></div><div class="cap" id="calSum"></div></div><button type="button" class="icon-btn" id="calNext" aria-label="Next">›</button></div>
      <div id="calBody"></div>
      <div class="cal-legend" aria-hidden="true"><span>Lost</span><i class="n4"></i><i class="n3"></i><i class="n2"></i><i class="n1"></i><i class="even"></i><i class="p1"></i><i class="p2"></i><i class="p3"></i><i class="p4"></i><span>Won</span></div>
      <div id="calDay" class="cal-day"></div>
    </div>
    <div class="card"><h3>Breakdown</h3><p class="cap">Sorted by hours played.</p>
      <div class="bd-tabs" id="bdTabs">${Object.entries(BD).map(([k, v]) => `<button type="button" data-k="${k}" aria-pressed="${k === S.bdDim}">${v.label}</button>`).join('')}</div>
      <div id="bdTable"></div></div>`;
  renderStats.last = L;
  drawCum(L); drawPeriods(L); drawBreakdown(L); drawCal(L);
  $('#calPrev').onclick = () => calNav(-1);
  $('#calNext').onclick = () => calNav(1);
  $('#calMode').onclick = e => { const b = e.target.closest('button'); if (!b || b.dataset.m === S.cal.mode) return; S.cal.mode = b.dataset.m; S.cal.sel = null; drawCal(L); };
  $('#calBody').onclick = e => {
    const d = e.target.closest('.cal-d[data-k]');
    if (d) { S.cal.sel = S.cal.sel === d.dataset.k ? null : d.dataset.k; drawCal(L); if (S.cal.sel) $('#calDay').scrollIntoView({ block: 'nearest', behavior: 'smooth' }); return; }
    const mm = e.target.closest('.cal-mini');
    if (mm) { S.cal.mode = 'month'; S.cal.mo = +mm.dataset.mo; S.cal.sel = null; drawCal(L); }
  };
  $('#calDay').onclick = e => { const b = e.target.closest('.sess'); if (b) editEntry(+b.dataset.id); };
  $('#bdTabs').onclick = e => { const b = e.target.closest('button'); if (!b) return; S.bdDim = b.dataset.k; $$('#bdTabs button').forEach(x => x.setAttribute('aria-pressed', String(x === b))); drawBreakdown(L); };
  renderStats.last = L;
}
const WD = [...Array(7)].map((_, i) => new Date(2024, 0, 1 + i).toLocaleDateString(undefined, { weekday: 'long' })); // Mon..Sun
const BD = {
  stakes: { label: 'Stakes', key: d => d.stakes },
  game: { label: 'Game', key: d => d.game },
  loc: { label: 'Location', key: d => d.loc },
  hu: { label: 'HU vs ring', key: d => d.hu ? 'Heads-up' : 'Ring / full table' },
  type: { label: 'Format', key: d => d.t === 'tourney' ? 'Tournament' : 'Cash game' },
  wd: { label: 'Weekday', key: d => WD[(parseAt(d.at).getDay() + 6) % 7], order: WD },
  len: { label: 'Length', key: d => d.min < 120 ? 'Under 2 h' : d.min < 240 ? '2–4 h' : d.min < 480 ? '4–8 h' : '8 h +', order: ['Under 2 h', '2–4 h', '4–8 h', '8 h +'] },
  grade: { label: 'Game rating', key: d => GRADE_LABEL[d.grade] || 'Not rated', order: [...GRADES.map(g => GRADE_LABEL[g]), 'Not rated'] },
};
/* ---------- results calendar ----------
 * Each day is shaded by its net result: blue for winning days, red for losing days, darker =
 * bigger. The scale is relative to your own big days (90th percentile), so a few huge
 * days don't wash everything else out. The amount is always printed too, so colour is never
 * the only cue. */
function dayKey(dt) { return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}`; }
function calDays(L) {
  const m = new Map();
  for (const d of L) {
    const k = (d.at || '').slice(0, 10);
    if (!m.has(k)) m.set(k, { net: 0, min: 0, n: 0 });
    const x = m.get(k); x.net += d.res; x.min += d.min; x.n++;
  }
  const abs = [...m.values()].map(x => Math.abs(x.net)).filter(Boolean).sort((a, b) => a - b);
  const ref = abs.length ? abs[Math.min(abs.length - 1, Math.floor(abs.length * 0.9))] : 1;
  return { m, ref: ref || 1 };
}
function calLevel(net, ref) {
  if (!net) return 'even';
  const lv = Math.max(1, Math.min(4, Math.ceil(Math.sqrt(Math.abs(net) / ref) * 4))); // sqrt spreads the many small days
  return `${net > 0 ? 'p' : 'n'}${lv}`;
}
function shortAmt(n) {
  const a = Math.abs(n), s = n > 0 ? '+' : n < 0 ? '−' : '';
  if (a >= 10000) return s + Math.round(a / 1000) + 'k';
  if (a >= 1000) return s + (a / 1000).toFixed(1).replace(/\.0$/, '') + 'k';
  return s + Math.round(a);
}
const WD_SHORT = [...Array(7)].map((_, i) => new Date(2024, 0, 1 + i).toLocaleDateString(undefined, { weekday: 'narrow' }));
function monthCells(y, mo) {
  const first = new Date(y, mo, 1), days = new Date(y, mo + 1, 0).getDate();
  const lead = (first.getDay() + 6) % 7; // Monday first
  return { lead, days };
}
function drawCal(L) {
  const card = $('#calCard'); if (!card) return;
  const { m, ref } = calDays(L);
  const keys = [...m.keys()].sort();
  const C = S.cal;
  const firstK = keys[0], lastK = keys[keys.length - 1];
  const ym = k => [+k.slice(0, 4), +k.slice(5, 7) - 1];
  const [fy, fm] = ym(firstK), [ly, lm] = ym(lastK);
  const idx = (y, mo) => y * 12 + mo;
  // Start on the latest month with data; keep the user's place while it's still in range.
  if (C.y == null || idx(C.y, C.mo) > idx(ly, lm) || idx(C.y, C.mo) < idx(fy, fm)) { C.y = ly; C.mo = lm; C.sel = null; }
  if (C.mode === 'year' && (C.y < fy || C.y > ly)) C.y = ly;
  $$('#calMode button').forEach(b => b.setAttribute('aria-checked', String(b.dataset.m === C.mode)));
  const today = dayKey(new Date());
  let html = '';
  if (C.mode === 'month') {
    const { lead, days } = monthCells(C.y, C.mo);
    let net = 0, played = 0, won = 0;
    for (let d = 1; d <= days; d++) { const x = m.get(`${C.y}-${pad(C.mo + 1)}-${pad(d)}`); if (x) { net += x.net; played++; if (x.net > 0) won++; } }
    $('#calTitle').textContent = new Date(C.y, C.mo, 1).toLocaleDateString(undefined, { month: 'long', year: 'numeric' });
    $('#calSum').innerHTML = played ? `<span class="${cls(net)}">${money(net)}</span> · ${played} day${played === 1 ? '' : 's'} played · ${won} winning` : 'No sessions this month';
    $('#calPrev').disabled = idx(C.y, C.mo) <= idx(fy, fm);
    $('#calNext').disabled = idx(C.y, C.mo) >= idx(ly, lm);
    html += `<div class="cal-grid">${WD_SHORT.map(w => `<span class="cal-wd">${esc(w)}</span>`).join('')}`;
    for (let i = 0; i < lead; i++) html += '<span></span>';
    for (let d = 1; d <= days; d++) {
      const k = `${C.y}-${pad(C.mo + 1)}-${pad(d)}`, x = m.get(k);
      const label = x ? `${dateLabel(parseAt(k), true)}: ${money(x.net)}, ${x.n} session${x.n === 1 ? '' : 's'}` : dateLabel(parseAt(k), true);
      html += x
        ? `<button type="button" class="cal-d ${calLevel(x.net, ref)}${k === C.sel ? ' sel' : ''}${k === today ? ' today' : ''}" data-k="${k}" aria-label="${esc(label)}"><b>${d}</b><span>${shortAmt(x.net)}</span></button>`
        : `<span class="cal-d blank${k === today ? ' today' : ''}" aria-label="${esc(label)}"><b>${d}</b></span>`;
    }
    html += '</div>';
  } else {
    let net = 0, played = 0, won = 0;
    for (const [k, x] of m) if (+k.slice(0, 4) === C.y) { net += x.net; played++; if (x.net > 0) won++; }
    $('#calTitle').textContent = String(C.y);
    $('#calSum').innerHTML = played ? `<span class="${cls(net)}">${money(net)}</span> · ${played} day${played === 1 ? '' : 's'} played · ${won} winning` : 'No sessions this year';
    $('#calPrev').disabled = C.y <= fy;
    $('#calNext').disabled = C.y >= ly;
    html += '<div class="cal-year">';
    for (let mo = 0; mo < 12; mo++) {
      const { lead, days } = monthCells(C.y, mo);
      let mnet = 0, mplayed = 0, cells = '';
      for (let i = 0; i < lead; i++) cells += '<i></i>';
      for (let d = 1; d <= days; d++) {
        const x = m.get(`${C.y}-${pad(mo + 1)}-${pad(d)}`);
        if (x) { mnet += x.net; mplayed++; }
        cells += `<i class="${x ? calLevel(x.net, ref) : 'blank'}"></i>`;
      }
      const name = new Date(C.y, mo, 1).toLocaleDateString(undefined, { month: 'short' });
      html += `<button type="button" class="cal-mini" data-mo="${mo}" ${mplayed ? '' : 'disabled'} aria-label="${esc(name)}${mplayed ? ': ' + esc(money(mnet)) : ''}">
        <span class="cal-mini-h"><b>${esc(name)}</b><span class="${cls(mnet)}">${mplayed ? shortAmt(mnet) : ''}</span></span><span class="cal-mini-g">${cells}</span></button>`;
    }
    html += '</div>';
  }
  $('#calBody').innerHTML = html;
  // Sessions of the selected day
  const box = $('#calDay');
  if (C.mode === 'month' && C.sel && m.has(C.sel)) {
    const list = S.entries.filter(e => L.includes(e.d) && (e.d.at || '').startsWith(C.sel));
    const x = m.get(C.sel);
    box.innerHTML = `<h4>${esc(dateLabel(parseAt(C.sel), true))} · <span class="${cls(x.net)}">${money(x.net)}</span> · ${hm(x.min)}</h4><ul class="sessions">${list.map(sessItem).join('')}</ul>`;
  } else box.innerHTML = '';
}
function calNav(step) {
  const C = S.cal;
  if (C.mode === 'year') C.y += step;
  else { const t = C.y * 12 + C.mo + step; C.y = Math.floor(t / 12); C.mo = t % 12; }
  C.sel = null;
  drawCal(renderStats.last);
}
function drawBreakdown(L) {
  const dim = BD[S.bdDim]; const g = new Map();
  for (const d of L) { const k = dim.key(d); if (!g.has(k)) g.set(k, []); g.get(k).push(d); }
  let rows = [...g].map(([k, list]) => ({ k, ...agg(list) }));
  rows.sort(dim.order ? (a, b) => dim.order.indexOf(a.k) - dim.order.indexOf(b.k) : (a, b) => b.min - a.min);
  const maxAbs = Math.max(...rows.map(r => Math.abs(r.net)), 1);
  $('#bdTable').innerHTML = `<table class="bd"><thead><tr><th>${dim.label}</th><th>Sess.</th><th>Hours</th><th>Net</th><th>Per hour</th></tr></thead><tbody>${
    rows.map(r => `<tr><td>${esc(r.k)}</td><td>${r.n}</td><td>${hrs(r.min)}</td>
      <td class="barcell ${cls(r.net)}">${money(r.net)}<span class="mini ${r.net < 0 ? 'n' : 'p'}" data-w="${Math.max(2, Math.abs(r.net) / maxAbs * 100).toFixed(1)}"></span></td>
      <td class="${cls(r.hourly)}">${money(r.hourly)}</td></tr>`).join('')}</tbody></table>`;
  $$('#bdTable .mini').forEach(m => { m.style.width = m.dataset.w + '%'; }); // CSSOM, allowed by the CSP
}

/* ---------- SVG charts ---------- */
const NS = 'http://www.w3.org/2000/svg';
function niceTicks(min, max, count = 4) {
  if (min === max) { min -= 1; max += 1; }
  const span = max - min, step0 = span / count, mag = Math.pow(10, Math.floor(Math.log10(step0)));
  const step = [1, 2, 2.5, 5, 10].map(m => m * mag).find(s => s >= step0) || 10 * mag;
  const lo = Math.floor(min / step) * step, hi = Math.ceil(max / step) * step;
  const t = []; for (let v = lo; v <= hi + step / 2; v += step) t.push(Math.round(v * 1e6) / 1e6);
  return t;
}
function svgEl(tag, attrs) { const e = document.createElementNS(NS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); return e; }
function frame(el, H) {
  el.innerHTML = '';
  const W = Math.max(260, el.clientWidth);
  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img' });
  el.appendChild(svg);
  const tip = document.createElement('div'); tip.className = 'tip'; tip.hidden = true; el.appendChild(tip);
  return { svg, tip, W, H };
}
function yAxis(svg, ticks, y, x0, x1) {
  const g = svgEl('g', {});
  for (const v of ticks) {
    g.appendChild(svgEl('line', { x1: x0, x2: x1, y1: y(v), y2: y(v), class: v === 0 ? 'zero' : 'grid' }));
    const t = svgEl('text', { x: x0 - 6, y: y(v) + 4, 'text-anchor': 'end' }); t.textContent = moneyShort(v); g.appendChild(t);
  }
  svg.appendChild(g);
}
function placeTip(tip, el, x, y, html) {
  tip.innerHTML = html; tip.hidden = false;
  const w = tip.offsetWidth, W = el.clientWidth;
  tip.style.left = Math.min(Math.max(x, w / 2), W - w / 2) + 'px';
  tip.style.top = Math.max(y, tip.offsetHeight + 10) + 'px';
}
function drawCum(L) {
  const el = $('#chCum'); if (!el) return;
  const H = Math.round(Math.min(280, Math.max(190, el.clientWidth * 0.55)));
  const { svg, tip, W } = frame(el, H);
  let run = 0; const pts = [{ v: 0, d: null }].concat(L.map(d => ({ v: (run += d.res), d })));
  const vals = pts.map(p => p.v); const ticks = niceTicks(Math.min(0, ...vals), Math.max(0, ...vals));
  const padL = 46, padR = 10, padT = 10, padB = 24;
  const x = i => padL + (pts.length > 1 ? i / (pts.length - 1) : 0.5) * (W - padL - padR);
  const y = v => padT + (1 - (v - ticks[0]) / (ticks[ticks.length - 1] - ticks[0])) * (H - padT - padB);
  yAxis(svg, ticks, y, padL, W - padR);
  const line = pts.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(p.v).toFixed(1)}`).join('');
  svg.appendChild(svgEl('path', { d: `${line}L${x(pts.length - 1)},${y(0)}L${x(0)},${y(0)}Z`, class: 'area' }));
  svg.appendChild(svgEl('path', { d: line, class: 'line' }));
  // x labels: first and last date
  const xl = (i, anchor) => { const t = svgEl('text', { x: x(i), y: H - 6, 'text-anchor': anchor }); t.textContent = parseAt(pts[i].d.at).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: '2-digit' }); svg.appendChild(t); };
  xl(1, 'start'); if (pts.length > 2) xl(pts.length - 1, 'end');
  // last value label
  const last = pts[pts.length - 1];
  const xh = svgEl('line', { class: 'xh', y1: padT, y2: H - padB, visibility: 'hidden' });
  const dot = svgEl('circle', { r: 5, class: 'dot', visibility: 'hidden' });
  svg.append(xh, dot);
  svg.appendChild(svgEl('circle', { r: 4, class: 'dot', cx: x(pts.length - 1), cy: y(last.v) }));
  const show = ev => {
    const r = svg.getBoundingClientRect(); const px = (ev.clientX - r.left) * (W / r.width);
    let i = Math.round((px - padL) / ((W - padL - padR) / Math.max(1, pts.length - 1)));
    i = Math.min(pts.length - 1, Math.max(1, i));
    const p = pts[i];
    xh.setAttribute('x1', x(i)); xh.setAttribute('x2', x(i)); xh.setAttribute('visibility', 'visible');
    dot.setAttribute('cx', x(i)); dot.setAttribute('cy', y(p.v)); dot.setAttribute('visibility', 'visible');
    placeTip(tip, el, x(i) * r.width / W, y(p.v) * r.height / H,
      `<b>${money(p.v)}</b>${esc(dateLabel(parseAt(p.d.at), true))}<br>Session ${i}: <span class="${cls(p.d.res)}">${money(p.d.res)}</span> · ${hm(p.d.min)}<br>${esc(p.d.stakes)} ${esc(p.d.game)}`);
  };
  const hide = () => { tip.hidden = true; xh.setAttribute('visibility', 'hidden'); dot.setAttribute('visibility', 'hidden'); };
  svg.addEventListener('pointermove', show); svg.addEventListener('pointerdown', show); svg.addEventListener('pointerleave', hide);
  svg.setAttribute('aria-label', `Cumulative result, ending at ${money(last.v)} after ${L.length} sessions`);
}
function drawPeriods(L) {
  const el = $('#chPer'); if (!el) return;
  const first = parseAt(L[0].at), lastD = parseAt(L[L.length - 1].at);
  const months = (lastD.getFullYear() - first.getFullYear()) * 12 + lastD.getMonth() - first.getMonth() + 1;
  const mode = months > 36 ? 'year' : months >= 2 ? 'month' : 'day';
  $('#perTitle').textContent = { year: 'Results by year', month: 'Results by month', day: 'Results by day' }[mode];
  const keyOf = d => { const t = parseAt(d.at); return mode === 'year' ? `${t.getFullYear()}` : mode === 'month' ? `${t.getFullYear()}-${pad(t.getMonth() + 1)}` : `${t.getFullYear()}-${pad(t.getMonth() + 1)}-${pad(t.getDate())}`; };
  // continuous buckets (show empty months/days as gaps)
  const keys = []; const c = new Date(first.getFullYear(), mode === 'year' ? 0 : first.getMonth(), mode === 'day' ? first.getDate() : 1);
  while (c <= lastD) { keys.push(keyOf({ at: localISO(c) })); if (mode === 'year') c.setFullYear(c.getFullYear() + 1); else if (mode === 'month') c.setMonth(c.getMonth() + 1); else c.setDate(c.getDate() + 1); }
  const g = new Map(keys.map(k => [k, []])); L.forEach(d => g.get(keyOf(d))?.push(d));
  const B = keys.map(k => ({ k, ...agg(g.get(k)) }));
  const H = Math.round(Math.min(240, Math.max(170, el.clientWidth * 0.48)));
  const { svg, tip, W } = frame(el, H);
  const ticks = niceTicks(Math.min(0, ...B.map(b => b.net)), Math.max(0, ...B.map(b => b.net)));
  const padL = 46, padR = 6, padT = 10, padB = 24;
  const y = v => padT + (1 - (v - ticks[0]) / (ticks[ticks.length - 1] - ticks[0])) * (H - padT - padB);
  yAxis(svg, ticks, y, padL, W - padR);
  const slot = (W - padL - padR) / B.length, gap = Math.min(2 + slot * 0.25, 10), bw = Math.max(1, slot - gap);
  const label = (k, short) => {
    if (mode === 'year') return k;
    const [yy, mm, dd] = k.split('-').map(Number);
    return mode === 'month'
      ? new Date(yy, mm - 1, 1).toLocaleDateString(undefined, short ? (months > 12 ? { month: 'short', year: '2-digit' } : { month: 'short' }) : { month: 'long', year: 'numeric' })
      : new Date(yy, mm - 1, dd).toLocaleDateString(undefined, short ? { day: 'numeric' } : { weekday: 'short', day: 'numeric', month: 'short' });
  };
  const every = Math.ceil(B.length / Math.max(1, Math.floor((W - padL) / (mode === 'month' && months > 12 ? 58 : 44))));
  B.forEach((b, i) => {
    const x0 = padL + i * slot + gap / 2;
    if (b.n) {
      const y0 = y(0), y1 = y(b.net), h = Math.abs(y1 - y0), r = Math.min(4, bw / 2, h);
      const top = Math.min(y0, y1);
      const d = b.net >= 0
        ? `M${x0},${y0}V${top + r}Q${x0},${top} ${x0 + r},${top}H${x0 + bw - r}Q${x0 + bw},${top} ${x0 + bw},${top + r}V${y0}Z`
        : `M${x0},${y0}V${y1 - r}Q${x0},${y1} ${x0 + r},${y1}H${x0 + bw - r}Q${x0 + bw},${y1} ${x0 + bw},${y1 - r}V${y0}Z`;
      const bar = svgEl('path', { d: h < 0.5 ? `M${x0},${y0 - 1}h${bw}v2h${-bw}Z` : d, class: b.net >= 0 ? 'bar-pos' : 'bar-neg' });
      svg.appendChild(bar);
      const hit = svgEl('rect', { x: padL + i * slot, y: padT, width: slot, height: H - padT - padB, class: 'hit' });
      const on = () => {
        $$('.bar-hover', svg).forEach(n => n.classList.remove('bar-hover')); bar.classList.add('bar-hover');
        const r = svg.getBoundingClientRect();
        placeTip(tip, el, (x0 + bw / 2) * r.width / W, Math.min(y0, y1) * r.height / H,
          `<b class="${cls(b.net)}">${money(b.net)}</b>${esc(label(b.k))}<br>${b.n} session${b.n === 1 ? '' : 's'} · ${hrs(b.min)} h · ${money(b.hourly)}/h`);
      };
      hit.addEventListener('pointerenter', on); hit.addEventListener('pointerdown', on);
      svg.appendChild(hit);
    }
    if (i % every === 0) { const t = svgEl('text', { x: x0 + bw / 2, y: H - 6, 'text-anchor': 'middle' }); t.textContent = label(b.k, true); svg.appendChild(t); }
  });
  svg.addEventListener('pointerleave', () => { tip.hidden = true; $$('.bar-hover', svg).forEach(n => n.classList.remove('bar-hover')); });
  svg.setAttribute('aria-label', `Results by ${mode}`);
}

/* ================= settings ================= */
function renderListsEditor() {
  $('#listsEditor').innerHTML = Object.entries(LISTS).map(([k, label]) => {
    const arr = S.prefs.lists[k];
    return `<div class="lst"><h4>${label}</h4><div class="chips">${arr.length ? arr.map((v, i) => `<span class="chip">${esc(v)}<button type="button" data-l="${k}" data-i="${i}" aria-label="Remove ${esc(v)}">✕</button></span>`).join('') : '<span class="muted small">Empty</span>'}</div></div>`;
  }).join('');
}
function openSettings() {
  $('#whoami').textContent = `Signed in as ${S.name} · ${S.entries.length} session${S.entries.length === 1 ? '' : 's'}`;
  $('#setCurrency').value = cur();
  $('#setErr').textContent = '';
  renderListsEditor();
  renderBioSettings();
  $('#settings').showModal();
}
function csvCell(v) {
  v = String(v ?? '');
  if (/^[=+\-@]/.test(v) && isNaN(+v)) v = "'" + v; // stop spreadsheet formula injection
  return /[",;\n\r]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
}
function exportCsv() {
  const rows = [['date', 'type', 'location', 'game', 'stakes', 'hu', 'minutes', 'result', 'note', 'rating']];
  [...S.entries].reverse().forEach(({ d }) => rows.push([d.at.replace('T', ' '), d.t === 'tourney' ? 'tournament' : 'cash', d.loc, d.game, d.stakes, d.hu ? 1 : 0, d.min, d.res, d.note || '', d.grade || '']));
  const blob = new Blob(['﻿' + rows.map(r => r.map(csvCell).join(',')).join('\r\n')], { type: 'text/csv' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
  a.download = `pkrtrckr-${localISO(new Date()).slice(0, 10)}.csv`; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
function parseCsv(text) {
  const rows = []; let row = [], f = '', q = false;
  text = text.replace(/^﻿/, '');
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) { if (ch === '"') { if (text[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += ch; }
    else if (ch === '"') q = true;
    else if (ch === ',' || ch === ';') { row.push(f); f = ''; }
    else if (ch === '\n' || ch === '\r') { if (ch === '\r' && text[i + 1] === '\n') i++; row.push(f); rows.push(row); row = []; f = ''; }
    else f += ch;
  }
  if (f || row.length) { row.push(f); rows.push(row); }
  return rows.filter(r => r.some(c => c.trim()));
}
async function importCsv(file) {
  const err = $('#setErr'); err.textContent = '';
  try {
    if (!S.online) throw new Error('Importing needs a connection.');
    const rows = parseCsv(await file.text());
    if (rows.length < 2) throw new Error('The file has no rows.');
    const h = rows[0].map(x => x.trim().toLowerCase());
    const col = (...names) => h.findIndex(x => names.includes(x));
    const C = { at: col('date', 'datetime', 'start', 'end'), t: col('type', 'format'), loc: col('location', 'venue', 'place'), game: col('game'), stakes: col('stakes', 'limit', 'buyin', 'buy-in'), hu: col('hu', 'headsup', 'heads-up'), min: col('minutes', 'duration', 'mins'), res: col('result', 'profit', 'net', 'amount'), note: col('note', 'notes', 'comment', 'comments'), grade: col('rating', 'grade', 'game rating') };
    if (C.at < 0 || C.min < 0 || C.res < 0) throw new Error('Need at least these columns: date, minutes, result.');
    const items = [];
    for (const r of rows.slice(1)) {
      const g = k => (C[k] >= 0 ? (r[C[k]] || '').trim().replace(/^'/, '') : '');
      const at = parseAt(g('at'));
      const res = parseFloat(g('res').replace(/[^\d.,\-−]/g, '').replace('−', '-').replace(',', '.'));
      const min = parseInt(g('min'), 10);
      if (isNaN(at) || isNaN(res) || !(min > 0)) continue;
      const t = /tour|mtt|sng|sit/i.test(g('t')) ? 'tourney' : 'cash';
      const it = { t, at: localISO(at), loc: g('loc') || 'Unknown', game: g('game') || 'Unknown', stakes: g('stakes') || '?', hu: /^(1|true|yes|y|hu|x)$/i.test(g('hu')), min, res: Math.round(res * 100) / 100 };
      const note = g('note').slice(0, 2000); if (note) it.note = note;
      const gr = g('grade').toUpperCase(); if (GRADES.includes(gr)) it.grade = gr;
      items.push(it);
    }
    if (!items.length) throw new Error('No valid rows found.');
    if (!confirm(`Import ${items.length} session${items.length === 1 ? '' : 's'}?`)) return;
    busy(`Encrypting ${items.length} sessions…`);
    for (let i = 0; i < items.length; i += 1000) {
      const chunk = items.slice(i, i + 1000);
      const boxes = []; for (const d of chunk) boxes.push(await seal(d, 'entry'));
      const r = await api('import', { items: boxes });
      r.ids.forEach((id, j) => { S.entries.push({ id, d: chunk[j] }); S.boxes.set(id, boxes[j]); });
    }
    sortEntries(); saveCache();
    for (const d of items) for (const [k, v] of [['locations', d.loc], ['games', d.game], [d.t === 'tourney' ? 'buyins' : 'stakes', d.stakes]]) if (!S.prefs.lists[k].includes(v)) S.prefs.lists[k].push(v);
    await savePrefs();
    renderListsEditor(); resetForm(); renderRecent();
    toast(`Imported ${items.length} sessions`);
  } catch (ex) { err.textContent = ex.message; }
  finally { busy(); $('#importCsv').value = ''; }
}
async function deleteAccount() {
  const err = $('#setErr'); err.textContent = '';
  if (!confirm(`Permanently delete the account "${S.name}" and all ${S.entries.length} sessions? This can’t be undone.`)) return;
  const pass = prompt('Type your passphrase to confirm');
  if (!pass) return;
  busy('Deleting…');
  try {
    const k = await deriveKeys(pass, S.salt, S.iter);
    await api('delete_account', { auth: k.auth });
    const b = bioGet(); if (b && b.name === S.name) bioSet(null);
    forgetDevice(S.name); Q = [];
    store('pkr.name', null); S.name = '';
    lock('Account deleted.');
  } catch (ex) { err.textContent = ex.message; }
  finally { busy(); }
}

/* ================= wire up ================= */
function init() {
  $('#authTabs').addEventListener('click', e => { const b = e.target.closest('button'); if (b) setAuthMode(b.dataset.mode); });
  $('#authForm').addEventListener('submit', onAuth);
  $('#bioBtn').addEventListener('click', bioUnlock);
  $('#bioCardOn').addEventListener('click', () => { $('#bioCardErr').textContent = ''; bioTurnOn(true); });
  $('#bioCardNo').addEventListener('click', () => { store('pkr.bioAsked', '1'); $('#bioCard').hidden = true; });
  $('#bioToggle').addEventListener('click', () => {
    $('#setErr').textContent = '';
    const b = bioGet();
    if (b && b.name === S.name) { bioSet(null); toast('Fingerprint unlock turned off'); renderBioSettings(); }
    else bioTurnOn(false);
  });

  $$('.tabs button').forEach(b => b.addEventListener('click', () => { if (b.dataset.go === 'add' && S.editId) resetForm(); go(b.dataset.go); }));
  $('#typeSeg').addEventListener('click', e => { const b = e.target.closest('button'); if (b) setType(b.dataset.type); });
  $('#pmSeg').addEventListener('click', e => { const b = e.target.closest('button'); if (b) setSign(+b.dataset.sign); });
  $$('.combo').forEach(c => {
    $('.add-btn', c).addEventListener('click', () => toggleAdd(c));
    $('.add-row .btn', c).addEventListener('click', () => addToList(c));
    $('.add-row input', c).addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); addToList(c); } if (e.key === 'Escape') toggleAdd(c, false); });
  });
  $('#fMinutes').addEventListener('input', minutesHint);
  $('#fNote').addEventListener('input', noteInput);
  $('#fGrade').addEventListener('change', gradeShow);
  let st; $('#listSearch').addEventListener('input', () => { clearTimeout(st); st = setTimeout(() => { S.page = 0; renderList(); }, 120); });
  $('#fWhen').addEventListener('input', whenSummary);
  $('#fAmount').addEventListener('input', e => { const v = e.target.value; if (v.startsWith('-')) { e.target.value = v.slice(1); setSign(-1); } });
  $('#entryForm').addEventListener('submit', onSave);
  $('#cancelEdit').addEventListener('click', () => { resetForm(); go('list'); });
  $('#deleteEntry').addEventListener('click', onDelete);

  const openFromList = e => { const b = e.target.closest('.sess'); if (b) editEntry(+b.dataset.id); };
  $('#sessionList').addEventListener('click', openFromList);
  $('#recentBox').addEventListener('click', openFromList);
  $('#prevPage').addEventListener('click', () => { S.page--; renderList(); window.scrollTo(0, 0); });
  $('#nextPage').addEventListener('click', () => { S.page++; renderList(); window.scrollTo(0, 0); });

  [...FILTER_IDS, 'flFrom', 'flTo'].forEach(id => $('#' + id).addEventListener('change', renderStats));
  $('#flReset').addEventListener('click', () => { FILTER_IDS.forEach(id => $('#' + id).value = id === 'flPeriod' ? 'all' : ''); $('#flFrom').value = $('#flTo').value = ''; renderStats(); });
  let rz; window.addEventListener('resize', () => { clearTimeout(rz); rz = setTimeout(() => { if (S.view === 'stats' && renderStats.last) { drawCum(renderStats.last); drawPeriods(renderStats.last); } }, 150); });

  $('#menuBtn').addEventListener('click', openSettings);
  $('#settings').addEventListener('click', e => { if (e.target === e.currentTarget) e.currentTarget.close(); });
  $('#setCurrency').addEventListener('change', e => { S.prefs.currency = e.target.value; savePrefs(true); $('#curSym').textContent = curSymbol(); renderRecent(); if (S.view === 'list') renderList(); });
  $('#listsEditor').addEventListener('click', e => {
    const b = e.target.closest('button[data-l]'); if (!b) return;
    S.prefs.lists[b.dataset.l].splice(+b.dataset.i, 1); savePrefs(true); renderListsEditor();
    ['locations', 'games', 'stakes'].forEach(k => fillSelect(k));
  });
  $('#exportCsv').addEventListener('click', exportCsv);
  $('#importCsv').addEventListener('change', e => { if (e.target.files[0]) importCsv(e.target.files[0]); });
  $('#logoutBtn').addEventListener('click', async () => { await api('logout').catch(() => {}); lock(''); });
  $('#deleteAccount').addEventListener('click', deleteAccount);

  ['pointerdown', 'keydown', 'scroll', 'touchstart'].forEach(ev => window.addEventListener(ev, activity, { passive: true }));
  document.addEventListener('visibilitychange', () => {
    // If the phone slept past the idle limit, lock as soon as it's visible again.
    if (document.visibilityState === 'visible' && S.key && Date.now() - (activity.at || Date.now()) > IDLE_MS) lock('Signed out after 15 minutes of inactivity.');
    else if (document.visibilityState === 'visible' && S.key && Q.length) flushSoon();
  });
  window.addEventListener('online', () => { if (S.key) api('ping').catch(() => {}); });
  window.addEventListener('offline', () => setOnline(false));
  $$('#oddsGames button').forEach(b => b.addEventListener('click', () => setOddsGame(b.dataset.game)));
  window.addEventListener('online', () => { if (S.view === 'odds') renderOdds(); });
  window.addEventListener('offline', () => { if (S.view === 'odds') renderOdds(); });
  // Phone switched between light and dark: reload the calculator in the matching colours.
  if (window.matchMedia) matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => { if (S.view === 'odds') renderOdds(); });
  // The 'online' event isn't reliable everywhere, so also check every 15 s while there's something to do.
  setInterval(() => {
    if (!S.key || flushing) return;
    if (Q.length) flush();
    else if (!S.online || S.offlineSession) api('ping').catch(() => {});
  }, 15000);
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => { /* offline start just won't be available */ });
  window.addEventListener('pointerdown', () => { activity.at = Date.now(); }, { passive: true });
  window.addEventListener('keydown', () => { activity.at = Date.now(); }, { passive: true });

  S.name = load('pkr.name') || '';
  if (!S.name) setAuthMode('signup');
  lock('');
  if (!S.name) setAuthMode('signup');
  if (location.hash === '#signup') { setAuthMode('signup'); history.replaceState(null, '', location.pathname + location.search); }
}
document.addEventListener('DOMContentLoaded', init);
})();
