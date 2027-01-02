// =====================================================================================================
// VYQILPAY MERCHANT SERVICE (its own Cloudflare Worker, separate from the payments/sponsor worker)
// Merchants, payment requests, API keys, webhooks, on-chain verification, statements.
// It NEVER holds funds or keys. It only reads the Solana chain and remembers who asked to be paid.
//
//  Public (no sign-in):
//    GET  /m/pub?u=name.biz     merchant name + verified badge (for the "pay a business" page)
//    GET  /m/r?id=...           one payment request (safe fields) + its verified status
//    POST /m/open               { u, amount }  customer-entered amount for a permanent QR
//    POST /m/r/report           { id, signature }  the customer app tells us which transaction it sent
//  Merchant (Firebase sign-in OR an API key "vqk_live_..."):
//    GET  /m/me   POST /m/profile   POST /m/challenge   POST /m/verify   POST /m/settings
//    POST /m/request   POST /m/cancel   GET /m/list   GET /m/statement?month=YYYY-MM
//    POST /m/webhook   POST /m/apikey   POST /m/apikey/revoke
//  Settings (Cloudflare dashboard): ALLOWED_ORIGIN, FIREBASE_PROJECT_ID, SOLANA_RPC (secret), SITE_URL,
//    and a Durable Object binding named MHUB to class MerchantHub (SQLite).
// =====================================================================================================

export const FEE_WALLET = 'HeGjhmZESYB17wcErsq82GcrAhwKyzQL8SZEqd8D6uQV';
export const MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
export const FEE_BPS = 200n;                    // 2%, paid by the merchant out of the gross amount
const MAX_STARTUP = 2000000n;                   // one-time USDC account opening cost allowed on top of the 2% ($2)
const MIN_CENTS = 50, MAX_CENTS = 10000000;     // $0.50 .. $100,000.00
const EXPIRE_MIN = 15, EXPIRE_MAX = 1440;
const RANK = { none: 0, api: 1, cashier: 1, manager: 2, owner: 3 };
// Lowest role allowed to run each operation. Cashiers: sell and look. Managers: refunds, staff, settings, statements. Owners: also delete the account.
const NEED = { me: 0, profile: 0, request: 1, cancel: 1, list: 1, statement: 2, settings: 2, challenge: 2, verify: 2, apikey: 2, apikey_revoke: 2, webhook: 2, staff: 2, refund: 2, delete: 3 };
const LOOKS_LIKE_VYQIL = /(v_*y_*[qg9]_*[il1]_*[il1]|y_*[qg9]_*[il1]_*[il1]|v_*[qg9]_*[il1]_*[il1]|v_*y_*[il1]_*[il1]|v_*y_*[qg9]_*[il1]|[a-z0-9]_*y_*[qg9]_*[il1]_*[il1]|v_*[a-z0-9]_*[qg9]_*[il1]_*[il1]|v_*y_*[a-z0-9]_*[il1]_*[il1]|v_*y_*[qg9]_*[a-z0-9]_*[il1]|v_*y_*[qg9]_*[il1]_*[a-z0-9]|v_*[a-z0-9]_*y_*[qg9]_*[il1]_*[il1]|v_*y_*[a-z0-9]_*[qg9]_*[il1]_*[il1]|v_*y_*[qg9]_*[a-z0-9]_*[il1]_*[il1]|v_*y_*[qg9]_*[il1]_*[a-z0-9]_*[il1]|y_*v_*[qg9]_*[il1]_*[il1]|v_*[qg9]_*y_*[il1]_*[il1]|v_*y_*[il1]_*[qg9]_*[il1])/;   // never given to anyone but a Vyqil admin: vyqil, vyqi1, vyqll, v_y_q_i_l, vygil, vyqi...
const HANDLE = /^[a-z0-9_]{3,24}\.biz$/;        // business handles always end in .biz; personal usernames can never contain a dot

// ---------------------------------------------------------------- small helpers
const B58A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function b58enc(u8) { let n = 0n; for (let i = 0; i < u8.length; i++) n = (n << 8n) | BigInt(u8[i]); let s = ''; while (n > 0n) { s = B58A[Number(n % 58n)] + s; n /= 58n; } let z = 0; while (z < u8.length && u8[z] === 0) z++; return '1'.repeat(z) + s; }
export function b58dec(str) { let n = 0n; for (let i = 0; i < str.length; i++) { const v = B58A.indexOf(str[i]); if (v < 0) throw new Error('bad-base58'); n = n * 58n + BigInt(v); } const out = []; while (n > 0n) { out.unshift(Number(n & 255n)); n >>= 8n; } let z = 0; while (z < str.length && str[z] === '1') z++; return Uint8Array.from(new Array(z).fill(0).concat(out)); }
function b64dec(s) { const bin = atob(s), o = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o; }
function d64(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return b64dec(s); }
const hex = (u8) => Array.from(u8).map((b) => b.toString(16).padStart(2, '0')).join('');
async function sha256hex(s) { return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))); }
export async function hmacHex(secret, msg) { const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); return hex(new Uint8Array(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(msg)))); }
function rand(n) { return crypto.getRandomValues(new Uint8Array(n)); }
const rid = () => hex(rand(12));                          // request id, 96 bits, unguessable
const clean = (s, n) => String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, n);
const now = () => Date.now();

// "12.50" -> 1250 cents. Whole dollars or up to 2 decimals only.
export function parseCents(v) {
  const s = String(v == null ? '' : v).trim();
  if (!/^\d{1,9}(\.\d{1,2})?$/.test(s)) return null;
  const c = Math.round(parseFloat(s) * 100);
  return c >= MIN_CENTS && c <= MAX_CENTS ? c : null;
}
// The fee is worked out from the GROSS amount and never added on top. USDC has 6 decimals; 1 cent = 10000 units.
export function split(grossUnits) {
  const g = BigInt(grossUnits), fee = (g * FEE_BPS + 9999n) / 10000n;
  return { gross: g, fee: fee, net: g - fee };
}

// ---------------------------------------------------------------- reading the chain
// Pure check: does this parsed Solana transaction really pay this request? No trust in anything the browser says.
export function verifyTx(tx, o) {
  if (!tx || !tx.meta) return { ok: false, error: 'not-found' };
  if (tx.meta.err) return { ok: false, error: 'failed' };
  const msg = tx.transaction && tx.transaction.message; if (!msg) return { ok: false, error: 'bad-tx' };
  const keys = (msg.accountKeys || []).map((k) => (typeof k === 'string' ? k : k.pubkey));
  if (keys.indexOf(o.ref) < 0) return { ok: false, error: 'no-reference' };
  const delta = {};
  const add = (arr, sign) => (arr || []).forEach((b) => { if (b.mint !== o.mint || !b.owner) return; delta[b.owner] = (delta[b.owner] || 0n) + sign * BigInt(b.uiTokenAmount.amount); });
  add(tx.meta.postTokenBalances, 1n); add(tx.meta.preTokenBalances, -1n);
  const R = delta[o.merchantWallet] || 0n, F = delta[FEE_WALLET] || 0n, gross = BigInt(o.gross);
  if (R <= 0n) return { ok: false, error: 'merchant-not-paid' };
  if (R + F !== gross) return { ok: false, error: 'wrong-amount' };            // the customer's wallet must lose exactly the gross amount
  const need = (gross * FEE_BPS + 9999n) / 10000n;
  if (F < need || F > need + MAX_STARTUP) return { ok: false, error: 'wrong-fee' };
  let payer = ''; Object.keys(delta).forEach((k) => { if (delta[k] < 0n && delta[k] === -gross) payer = k; });
  if (!payer) return { ok: false, error: 'wrong-payer' };
  return { ok: true, payer: payer, merchantUnits: R, feeUnits: F, startupUnits: F - need };
}

// Pure check: did the business wallet really send this refund to the customer? (needs the reference key when found by reference)
export function verifyRefund(tx, o) {
  if (!tx || !tx.meta) return { ok: false, error: 'not-found' };
  if (tx.meta.err) return { ok: false, error: 'failed' };
  const msg = tx.transaction && tx.transaction.message; if (!msg) return { ok: false, error: 'bad-tx' };
  const keys = (msg.accountKeys || []).map((k) => (typeof k === 'string' ? k : k.pubkey));
  if (o.ref && keys.indexOf(o.ref) < 0) return { ok: false, error: 'no-reference' };
  const delta = {};
  const add = (arr, sign) => (arr || []).forEach((b) => { if (b.mint !== o.mint || !b.owner) return; delta[b.owner] = (delta[b.owner] || 0n) + sign * BigInt(b.uiTokenAmount.amount); });
  add(tx.meta.postTokenBalances, 1n); add(tx.meta.preTokenBalances, -1n);
  const U = BigInt(o.units);
  if ((delta[o.to] || 0n) < U) return { ok: false, error: 'customer-not-paid' };
  if ((delta[o.from] || 0n) > -U) return { ok: false, error: 'wrong-sender' };
  return { ok: true };
}

async function rpc(env, method, params) {
  const r = await fetch(env.SOLANA_RPC, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: method, params: params }) });
  const j = await r.json(); if (j.error) throw new Error(j.error.message || 'rpc'); return j.result;
}

// ---------------------------------------------------------------- Firebase sign-in check (same method as the payments worker)
let jwks = null, jwksAt = 0;
async function jwk(kid) {
  if (!jwks || now() - jwksAt > 3600000) { const r = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com', { cf: { cacheTtl: 3600, cacheEverything: true } }); if (!r.ok) throw new Error('keys'); jwks = (await r.json()).keys || []; jwksAt = now(); }
  return jwks.filter((k) => k.kid === kid)[0];
}
async function firebaseUser(token, env) {
  const p = String(token).split('.'); if (p.length !== 3) return null;
  let head, c; try { head = JSON.parse(new TextDecoder().decode(d64(p[0]))); c = JSON.parse(new TextDecoder().decode(d64(p[1]))); } catch (e) { return null; }
  const t = Math.floor(now() / 1000), pid = env.FIREBASE_PROJECT_ID;
  if (head.alg !== 'RS256' || !head.kid || c.aud !== pid || c.iss !== 'https://securetoken.google.com/' + pid || !c.sub || c.exp < t || c.iat > t + 300) return null;
  const k = await jwk(head.kid); if (!k) return null;
  const key = await crypto.subtle.importKey('jwk', k, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, d64(p[2]), new TextEncoder().encode(p[0] + '.' + p[1]));
  return ok ? { uid: c.sub, email: String(c.email || '').toLowerCase(), verified: c.email_verified === true } : null;
}
async function edVerify(pubB58, msg, sig) {
  try {
    const raw = b58dec(pubB58); if (raw.length !== 32) return false;
    let k; try { k = await crypto.subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']); return await crypto.subtle.verify({ name: 'Ed25519' }, k, sig, msg); }
    catch (e) { k = await crypto.subtle.importKey('raw', raw, { name: 'NODE-ED25519', namedCurve: 'NODE-ED25519' }, false, ['verify']); return await crypto.subtle.verify('NODE-ED25519', k, sig, msg); }
  } catch (e) { return false; }
}

// ---------------------------------------------------------------- web front door
function origins(env) { return String(env.ALLOWED_ORIGIN || '').split(',').map((x) => x.trim()).filter(Boolean); }
function cors(env, origin) { const ok = origins(env).indexOf(origin) >= 0; return { 'Access-Control-Allow-Origin': ok ? origin : (origins(env)[0] || ''), 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Vq-2fa', 'Vary': 'Origin' }; }
function reply(env, origin, obj, status, extra) { return new Response(typeof obj === 'string' ? obj : JSON.stringify(obj), { status: status || 200, headers: Object.assign({ 'Content-Type': typeof obj === 'string' ? 'text/csv; charset=utf-8' : 'application/json', 'Cache-Control': 'no-store' }, cors(env, origin), extra || {}) }); }

const AUTH_PATHS = ['/m/backup', '/m/restore', '/m/staff', '/m/refund', '/m/delete', '/m/me', '/m/profile', '/m/challenge', '/m/verify', '/m/settings', '/m/request', '/m/cancel', '/m/list', '/m/statement', '/m/webhook', '/m/apikey', '/m/apikey/revoke'];
const API_KEY_OK = ['/m/me', '/m/request', '/m/cancel', '/m/list', '/m/statement'];   // an API key can create and read requests, never change the wallet or settings

// Two-step sign-in lock. A signed-in person who turned on authenticator-app codes in VyqilPay must show the code-screen proof on every call below.
// Asks the vyqil-pay worker (service binding named PAY). If PAY is not connected, two-step is not switched on for this worker and calls go through.
// If PAY is connected but cannot answer, the call is refused ('2fa-unavailable') instead of passing unchecked. API keys (server-to-server) are not covered.
const tfaSeen = {};
async function tfaOk(req, env, token, origin) {
  if (!env.PAY) return true;
  const proof = req.headers.get('X-Vq-2fa') || '', ck = token.slice(-24) + '|' + proof, hit = tfaSeen[ck];
  if (hit && hit > Date.now()) return true;
  try {
    const r = await env.PAY.fetch('https://pay/2fa/status', { method: 'POST', headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json', Origin: origin || (origins(env)[0] || '') }, body: JSON.stringify({ proof: proof }) });
    if (r.status !== 200) {
      if (r.status < 500) return true;   // 4xx: not a valid sign-in; the checks here decide
      let e0 = {}; try { e0 = await r.json(); } catch (x) { /* empty */ }
      return e0.error === 'not-set-up' ? true : 'down';
    }
    const j = await r.json();
    if (!j.enrolled || j.proofOk) { tfaSeen[ck] = Date.now() + 60000; const ks = Object.keys(tfaSeen); if (ks.length > 500) delete tfaSeen[ks[0]]; return true; }
    return false;
  } catch (e) { return 'down'; }
}

// Owner accounts allowed to download a backup: ADMIN_EMAILS (a plain setting, not a secret) lists their sign-in emails, separated by commas.
function isAdmin(env, email) {
  const list = String(env.ADMIN_EMAILS || '').toLowerCase().split(',').map((x) => x.trim()).filter(Boolean);
  return !!email && list.indexOf(String(email).toLowerCase()) >= 0;
}

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin') || '';
    const url = new URL(req.url), path = url.pathname;
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(env, origin) });
    if (Number(req.headers.get('Content-Length') || 0) > (path === '/m/restore' ? 3000000 : 20000)) return reply(env, origin, { error: 'too-big' }, 413);
    if (path === '/' || path === '/health') return reply(env, origin, { ok: true, service: 'vyqil-merchant' });
    const hub = env.MHUB.get(env.MHUB.idFromName('main'));
    const call = async (op, args) => { const r = await hub.fetch('https://hub/op', { method: 'POST', body: JSON.stringify({ op: op, a: args }) }); return { status: r.status, body: await r.json() }; };
    const out = (r) => reply(env, origin, r.body, r.status);
    // Browsers must come from our own site. Server-to-server API-key calls send no Origin header.
    const browser = !!origin; if (browser && origins(env).indexOf(origin) < 0) return reply(env, origin, { error: 'origin-not-allowed' }, 403);
    const ip = req.headers.get('CF-Connecting-IP') || 'x';
    try {
      if (req.method === 'GET' && path === '/m/pub') return out(await call('pub', { u: clean(url.searchParams.get('u'), 40).toLowerCase() }));
      if (req.method === 'GET' && path === '/m/refund/get') return out(await call('refund_get', { id: clean(url.searchParams.get('id'), 40) }));
      if (req.method === 'POST' && path === '/m/refund/report') { let b2; try { b2 = await req.json(); } catch (e) { return reply(env, origin, { error: 'bad-json' }, 400); } return out(await call('refund_apireport', { id: clean(b2.id, 40), signature: clean(b2.signature, 100), env: envPick(env), ip: ip })); }
      if (req.method === 'GET' && path === '/m/refunds') return out(await call('refunds_bysig', { sigs: String(url.searchParams.get('sigs') || '').slice(0, 2000), ip }));
      if (req.method === 'GET' && path === '/m/r') return out(await call('get', { id: clean(url.searchParams.get('id'), 40), env: envPick(env) }));
      if (req.method === 'POST' && (path === '/m/open' || path === '/m/r/report')) {
        let b; try { b = await req.json(); } catch (e) { return reply(env, origin, { error: 'bad-json' }, 400); }
        if (path === '/m/open') return out(await call('open', { u: clean(b.u, 40).toLowerCase(), amount: b.amount, ip: ip, site: env.SITE_URL }));
        return out(await call('report', { id: clean(b.id, 40), signature: clean(b.signature, 100), env: envPick(env), ip: ip }));
      }
      if (AUTH_PATHS.indexOf(path) < 0) return reply(env, origin, { error: 'not-found' }, 404);
      const tok = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
      let uid = null, viaKey = false, email = '';
      if (/^vqk_(live|test)_[A-Za-z0-9]{20,}$/.test(tok)) {
        if (API_KEY_OK.indexOf(path) < 0) return reply(env, origin, { error: 'key-not-allowed', detail: 'API keys cannot change settings.' }, 403);
        const k = await call('keyUid', { hash: await sha256hex(tok) }); if (!k.body.uid) return reply(env, origin, { error: 'bad-key' }, 401); uid = k.body.uid; viaKey = true;
      } else { const u = await firebaseUser(tok, env); if (!u) return reply(env, origin, { error: 'signin', detail: 'Please sign in again.' }, 401); if (!u.verified) return reply(env, origin, { error: 'verify-email', detail: 'Please verify your email first.' }, 403);
        const tf = await tfaOk(req, env, tok, origin);
        if (tf === 'down') return reply(env, origin, { error: '2fa-unavailable', detail: 'The two-step check is not answering. Try again in a minute.' }, 503);
        if (!tf) return reply(env, origin, { error: '2fa-required', detail: 'Enter your two-step code again.' }, 401);
        uid = u.uid; email = u.email; }
      if ((path === '/m/backup' || path === '/m/restore') && !isAdmin(env, email)) return reply(env, origin, { error: 'not-allowed', detail: 'Only the owner account can use backups.' }, 403);
      let b = {}; if (req.method === 'POST') { try { b = await req.json(); } catch (e) { return reply(env, origin, { error: 'bad-json' }, 400); } }
      const a = Object.assign({}, b, { uid: uid, email: email, viaKey: viaKey, site: env.SITE_URL, env: envPick(env), month: url.searchParams.get('month') || '', ip: ip });
      const op = path.slice(3).replace('/', '_');
      const r = await call(op, a);
      if (path === '/m/statement' && r.status === 200) return reply(env, origin, r.body.csv, 200, { 'Content-Disposition': 'attachment; filename="vyqilpay-' + (a.month || 'all') + '.csv"' });
      return out(r);
    } catch (e) { return reply(env, origin, { error: 'busy', detail: 'Something went wrong. Please try again.' }, 502); }
  }
};
function envPick(env) { return { SOLANA_RPC: env.SOLANA_RPC || '' }; }

// ---------------------------------------------------------------- all data and rules live here
export class MerchantHub {
  constructor(state, env) {
    this.state = state; this.env = env; this.sql = state.storage.sql;
    this.sql.exec('CREATE TABLE IF NOT EXISTS merchants (uid TEXT PRIMARY KEY, name TEXT, handle TEXT UNIQUE, wallet TEXT, verified INTEGER DEFAULT 0, threshold TEXT DEFAULT \'confirmed\', hook_url TEXT, hook_secret TEXT, created INTEGER)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS apikeys (hash TEXT PRIMARY KEY, uid TEXT, label TEXT, created INTEGER, last INTEGER)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS challenges (uid TEXT PRIMARY KEY, wallet TEXT, msg TEXT, exp INTEGER)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY, uid TEXT, ref TEXT, units TEXT, cents INTEGER, invoice TEXT, note TEXT, status TEXT, source TEXT, created INTEGER, expires INTEGER, sig TEXT, payer TEXT, m_units TEXT, f_units TEXT, s_units TEXT, confirmed_at INTEGER, finalized_at INTEGER, idem TEXT, issue TEXT, wallet TEXT, checked INTEGER DEFAULT 0)');
    this.sql.exec('CREATE UNIQUE INDEX IF NOT EXISTS req_idem ON requests (uid, idem) WHERE idem IS NOT NULL AND idem != \'\'');
    this.sql.exec('CREATE INDEX IF NOT EXISTS req_uid ON requests (uid, created)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS events (n INTEGER PRIMARY KEY AUTOINCREMENT, req TEXT, uid TEXT, type TEXT, at INTEGER)');   // append-only history
    this.sql.exec('CREATE TABLE IF NOT EXISTS deliveries (id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT, url TEXT, body TEXT, attempts INTEGER DEFAULT 0, next_at INTEGER, state TEXT DEFAULT \'queued\', last TEXT)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS rate (k TEXT PRIMARY KEY, n INTEGER, win INTEGER)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS staff (email TEXT PRIMARY KEY, merchant TEXT, uid TEXT, name TEXT, role TEXT, created INTEGER)');
    this.sql.exec('CREATE INDEX IF NOT EXISTS staff_m ON staff (merchant)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS refunds (id TEXT PRIMARY KEY, req TEXT, uid TEXT, ref TEXT, units TEXT, reason TEXT, by TEXT, status TEXT, sig TEXT, to_wallet TEXT, from_wallet TEXT, created INTEGER, checked INTEGER)');
    this.sql.exec('CREATE INDEX IF NOT EXISTS refunds_req ON refunds (req)');
    try { this.sql.exec('ALTER TABLE requests ADD COLUMN by TEXT'); } catch (e) { /* already there */ }
    try { this.sql.exec('ALTER TABLE requests ADD COLUMN cust TEXT'); } catch (e) { /* already there */ }
  }
  out(o, s) { return new Response(JSON.stringify(o), { status: s || 200 }); }
  // Owner backup: every table that matters, as plain lists. Webhook secrets are left out on purpose (a business can create a new one); API keys are only stored as one-way hashes.
  op_backup() {
    const all = (t, cols) => this.sql.exec('SELECT ' + (cols || '*') + ' FROM ' + t).toArray();
    return this.out({
      service: 'vyqil-merchant', exportedAt: new Date().toISOString(),
      merchants: all('merchants', 'uid, name, handle, wallet, verified, threshold, hook_url, created'),
      staff: all('staff'), requests: all('requests'), refunds: all('refunds'), apikeys: all('apikeys'), events: all('events')
    });
  }

  // Owner restore from a backup file. It only ADDS what is missing (matched by id) and never overwrites or deletes anything that exists now.
  // a.dry = true only counts what would be added. Webhook addresses are not restored (their secrets are not in backups): set the webhook again.
  // The activity log is history and is not restored.
  op_restore(a) {
    const CAP = 20000, list = (x) => (Array.isArray(x) ? x.slice(0, CAP).filter((r) => r && typeof r === 'object') : []);
    const T = (v, n) => (v == null || v === '' ? null : String(v).slice(0, n || 200));
    const I = (v) => { if (v == null || v === '') return null; if (typeof v === 'string' && /^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d/.test(v)) { const t = Date.parse(v.replace(' ', 'T').slice(0, 19) + 'Z'); return Number.isFinite(t) ? t : null; } const n = Number(v); return Number.isFinite(n) ? Math.trunc(n) : null; };
    const has = (t, col, v) => !!this.sql.exec('SELECT 1 FROM ' + t + ' WHERE ' + col + '=? LIMIT 1', v).toArray()[0];
    const dry = !!a.dry, res = { added: {}, skipped: {}, bad: {} };
    const note = (k, kind) => { res[kind][k] = (res[kind][k] || 0) + 1; };
    const ins = (t, cols, vals) => this.sql.exec('INSERT OR IGNORE INTO ' + t + ' (' + cols.join(',') + ') VALUES (' + cols.map(() => '?').join(',') + ')', ...vals);
    const known = new Set(this.sql.exec('SELECT uid FROM merchants').toArray().map((r) => r.uid));
    const seenH = new Set();
    for (const r of list(a.merchants)) {
      const uid = T(r.uid, 128), handle = T(r.handle, 40) && T(r.handle, 40).toLowerCase(), wallet = T(r.wallet, 100);
      if (!uid || !handle || !wallet) { note('merchants', 'bad'); continue; }
      if (has('merchants', 'uid', uid)) { note('merchants', 'skipped'); continue; }
      if (has('merchants', 'handle', handle) || seenH.has(handle)) { note('merchants', 'skipped'); continue; }
      seenH.add(handle); known.add(uid); note('merchants', 'added');
      if (!dry) ins('merchants', ['uid', 'name', 'handle', 'wallet', 'verified', 'threshold', 'created'], [uid, T(r.name, 80), handle, wallet, r.verified ? 1 : 0, T(r.threshold, 20) || 'confirmed', I(r.created)]);
    }
    for (const r of list(a.staff)) {
      const email = T(r.email, 200) && T(r.email, 200).toLowerCase(), merchant = T(r.merchant, 128), role = T(r.role, 20);
      if (!email || !merchant || !known.has(merchant) || !(role === 'cashier' || role === 'manager')) { note('staff', 'bad'); continue; }
      if (has('staff', 'email', email)) { note('staff', 'skipped'); continue; }
      note('staff', 'added'); if (!dry) ins('staff', ['email', 'merchant', 'uid', 'name', 'role', 'created'], [email, merchant, T(r.uid, 128), T(r.name, 40), role, I(r.created)]);
    }
    for (const r of list(a.apikeys)) {
      const hash = T(r.hash, 64), uid = T(r.uid, 128);
      if (!hash || !/^[0-9a-f]{64}$/.test(hash) || !uid || !known.has(uid)) { note('apikeys', 'bad'); continue; }
      if (has('apikeys', 'hash', hash)) { note('apikeys', 'skipped'); continue; }
      note('apikeys', 'added'); if (!dry) ins('apikeys', ['hash', 'uid', 'label', 'created', 'last'], [hash, uid, T(r.label, 60), I(r.created), I(r.last)]);
    }
    const RC = ['id', 'uid', 'ref', 'units', 'cents', 'invoice', 'note', 'status', 'source', 'created', 'expires', 'sig', 'payer', 'm_units', 'f_units', 's_units', 'confirmed_at', 'finalized_at', 'idem', 'issue', 'wallet', 'checked', 'by', 'cust'];
    const RI = new Set(['cents', 'created', 'expires', 'confirmed_at', 'finalized_at', 'checked']);
    const rqIds = new Set();
    for (const r of list(a.requests)) {
      const id = T(r.id, 40), uid = T(r.uid, 128), status = T(r.status, 20);
      if (!id || !uid || !known.has(uid) || !status) { note('requests', 'bad'); continue; }
      if (has('requests', 'id', id)) { note('requests', 'skipped'); rqIds.add(id); continue; }
      rqIds.add(id); note('requests', 'added');
      if (!dry) ins('requests', RC, RC.map((c) => (RI.has(c) ? (c === 'checked' ? (I(r[c]) || 0) : I(r[c])) : T(r[c], c === 'note' || c === 'invoice' ? 500 : 200))));
    }
    const FC = ['id', 'req', 'uid', 'ref', 'units', 'reason', 'by', 'status', 'sig', 'to_wallet', 'from_wallet', 'created', 'checked'];
    for (const r of list(a.refunds)) {
      const id = T(r.id, 40), req = T(r.req, 40), uid = T(r.uid, 128);
      if (!id || !req || !uid || !known.has(uid) || !T(r.status, 20)) { note('refunds', 'bad'); continue; }
      if (has('refunds', 'id', id)) { note('refunds', 'skipped'); continue; }
      note('refunds', 'added'); if (!dry) ins('refunds', FC, FC.map((c) => (c === 'created' || c === 'checked' ? I(r[c]) : T(r[c], c === 'reason' ? 500 : 200))));
    }
    return this.out({ ok: true, dry, ...res });
  }

  limit(k, max, ms) { const t = now(), r = this.sql.exec('SELECT n, win FROM rate WHERE k=?', k).toArray()[0]; if (!r || t - r.win > ms) { this.sql.exec('INSERT OR REPLACE INTO rate VALUES (?,?,?)', k, 1, t); return true; } if (r.n >= max) return false; this.sql.exec('UPDATE rate SET n=n+1 WHERE k=?', k); return true; }
  me(uid) { return this.sql.exec('SELECT * FROM merchants WHERE uid=?', uid).toArray()[0] || null; }
  byHandle(h) { return this.sql.exec('SELECT * FROM merchants WHERE handle=?', h).toArray()[0] || null; }
  event(rq, type) { this.sql.exec('INSERT INTO events (req, uid, type, at) VALUES (?,?,?,?)', rq.id, rq.uid, type, now()); }

  async fetch(req) {
    const { op, a } = await req.json();
    const fn = this['op_' + op]; if (!fn) return this.out({ error: 'not-found' }, 404);
    const args = a || {};
    if (args.uid && NEED[op] !== undefined) {
      // Who is really asking? The owner, a staff member (mapped onto the business they work for), an API key, or a brand-new person.
      const act = this.actor(args);
      args.role = act.role; args.by = act.by; args.actorUid = args.uid; args.uid = act.uid;
      if (RANK[act.role] < NEED[op]) return this.out({ error: 'not-allowed', detail: NEED[op] >= 3 ? 'Only the owner can do this.' : 'Ask a manager or the owner to do this.' }, 403);
    }
    return fn.call(this, args);
  }
  actor(a) {
    if (a.viaKey) return { uid: a.uid, role: 'api', by: 'API' };
    const own = this.me(a.uid); if (own) return { uid: a.uid, role: 'owner', by: 'Owner' };
    let st = this.sql.exec('SELECT * FROM staff WHERE uid=?', a.uid).toArray()[0];
    if (!st && a.email) {   // first sign-in of someone the business added by email (the email is already verified by the front door)
      st = this.sql.exec('SELECT * FROM staff WHERE email=?', a.email).toArray()[0];
      if (st) this.sql.exec('UPDATE staff SET uid=? WHERE email=?', a.uid, a.email);
    }
    if (st && this.me(st.merchant)) return { uid: st.merchant, role: st.role === 'manager' ? 'manager' : 'cashier', by: st.name || st.email };
    return { uid: a.uid, role: 'none', by: '' };
  }

  // ---- merchants ----
  op_keyUid(a) { const r = this.sql.exec('SELECT uid FROM apikeys WHERE hash=?', a.hash).toArray()[0]; if (r) this.sql.exec('UPDATE apikeys SET last=? WHERE hash=?', now(), a.hash); return this.out({ uid: r ? r.uid : '' }); }
  op_pub(a) { const m = HANDLE.test(a.u) ? this.byHandle(a.u) : null; if (!m || !m.verified) return this.out({ error: 'not-found', detail: 'No verified business has that name.' }, 404); return this.out({ ok: true, handle: m.handle, name: m.name, business: true }); }
  op_me(a) {
    const m = this.me(a.uid); if (!m) return this.out({ ok: true, role: a.role, merchant: null });
    const boss = RANK[a.role] >= 2;
    const keys = boss ? this.sql.exec('SELECT label, created, last, substr(hash,1,6) AS id FROM apikeys WHERE uid=?', a.uid).toArray() : [];
    return this.out({ ok: true, role: a.role, merchant: { name: m.name, handle: m.handle, wallet: boss ? m.wallet : '', verified: !!m.verified, threshold: m.threshold, hookUrl: boss ? (m.hook_url || '') : '', hasSecret: boss && !!m.hook_secret }, keys: keys, site: a.site });
  }
  op_profile(a) {
    if (a.role !== 'none' && RANK[a.role] < 2) return this.out({ error: 'not-allowed', detail: 'Ask a manager or the owner to do this.' }, 403);
    const name = clean(a.name, 60), handle = clean(a.handle, 40).toLowerCase(), wallet = clean(a.wallet, 60);
    if (name.length < 2) return this.out({ error: 'bad-name', detail: 'Enter your business name.' }, 400);
    if (!HANDLE.test(handle)) return this.out({ error: 'bad-handle', detail: 'Business usernames are 3-24 letters, numbers or underscores, followed by .biz (example: joes_coffee.biz).' }, 400);
    let ok = false; try { ok = b58dec(wallet).length === 32; } catch (e) { /* invalid */ }
    if (!ok) return this.out({ error: 'bad-wallet', detail: 'That is not a Solana wallet address.' }, 400);
    if (LOOKS_LIKE_VYQIL.test(handle.replace(/\.biz$/, '')) && !isAdmin(this.env, a.email)) return this.out({ error: 'bad-handle', detail: 'That business username is not available. Please choose another.' }, 400);
    const taken = this.byHandle(handle); if (taken && taken.uid !== a.uid) return this.out({ error: 'taken', detail: 'That business username is already taken.' }, 409);
    const cur = this.me(a.uid);
    if (!cur) this.sql.exec('INSERT INTO merchants (uid, name, handle, wallet, verified, created) VALUES (?,?,?,?,0,?)', a.uid, name, handle, wallet, now());
    else { const changed = cur.wallet !== wallet; this.sql.exec('UPDATE merchants SET name=?, handle=?, wallet=?, verified=? WHERE uid=?', name, handle, wallet, changed ? 0 : cur.verified, a.uid); }
    return this.out({ ok: true });
  }
  // Wallet ownership check: sign a harmless message. It moves no money and gives us no permission over the wallet.
  op_challenge(a) {
    const m = this.me(a.uid); if (!m) return this.out({ error: 'no-profile', detail: 'Save your business profile first.' }, 400);
    const exp = now() + 10 * 60000, nonce = hex(rand(16));
    const msg = 'Vyqil wallet check (no payment, no permission to spend)\nBusiness: ' + m.handle + '\nWallet: ' + m.wallet + '\nNonce: ' + nonce + '\nExpires: ' + new Date(exp).toISOString();
    this.sql.exec('INSERT OR REPLACE INTO challenges VALUES (?,?,?,?)', a.uid, m.wallet, msg, exp);
    return this.out({ ok: true, message: msg });
  }
  async op_verify(a) {
    const m = this.me(a.uid), c = this.sql.exec('SELECT * FROM challenges WHERE uid=?', a.uid).toArray()[0];
    if (!m || !c || c.exp < now() || c.wallet !== m.wallet) return this.out({ error: 'expired', detail: 'That check expired. Start again.' }, 400);
    let sig; try { const s = String(a.signature || ''); sig = /^[1-9A-HJ-NP-Za-km-z]{80,90}$/.test(s) ? b58dec(s) : b64dec(s); } catch (e) { return this.out({ error: 'bad-signature' }, 400); }
    if (sig.length !== 64 || !(await edVerify(m.wallet, new TextEncoder().encode(c.msg), sig))) return this.out({ error: 'bad-signature', detail: 'That signature does not match this wallet.' }, 400);
    this.sql.exec('DELETE FROM challenges WHERE uid=?', a.uid); this.sql.exec('UPDATE merchants SET verified=1 WHERE uid=?', a.uid);
    return this.out({ ok: true });
  }
  op_settings(a) { const t = a.threshold === 'finalized' ? 'finalized' : 'confirmed'; this.sql.exec('UPDATE merchants SET threshold=? WHERE uid=?', t, a.uid); return this.out({ ok: true, threshold: t }); }

  // ---- requests ----
  makeRequest(m, cents, o) {
    const id = rid(), ref = b58enc(rand(32)), units = BigInt(cents) * 10000n, t = now();
    const mins = Math.min(EXPIRE_MAX, Math.max(5, Math.round(+o.expiresMin || EXPIRE_MIN)));
    if (o.idem) { const ex = this.sql.exec('SELECT * FROM requests WHERE uid=? AND idem=?', m.uid, o.idem).toArray()[0]; if (ex) return { rq: ex, existing: true }; }
    this.sql.exec('INSERT INTO requests (id, uid, ref, units, cents, invoice, note, status, source, created, expires, idem, wallet, by, cust) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
      id, m.uid, ref, units.toString(), cents, clean(o.invoice, 40), clean(o.note, 140), 'open', o.source || 'portal', t, t + mins * 60000, o.idem || null, m.wallet, clean(o.by, 60), clean(o.customer, 40));
    const rq = this.sql.exec('SELECT * FROM requests WHERE id=?', id).toArray()[0]; this.event(rq, 'created'); return { rq: rq, existing: false };
  }
  view(rq, m, site) {
    const s = split(rq.units), paid = rq.status === 'finalized' || (rq.status === 'confirmed' && m && m.threshold === 'confirmed');
    return { id: rq.id, status: rq.status, paid: paid, businessName: m ? m.name : '', handle: m ? m.handle : '', business: true, wallet: rq.wallet, ref: rq.ref, units: rq.units, usdCents: rq.cents, invoice: rq.invoice, note: rq.note,
      fee: s.fee.toString(), net: s.net.toString(), expiresAt: rq.expires, createdAt: rq.created, signature: rq.sig || '', issue: rq.issue || '', by: rq.by || '', customer: rq.cust || '', refunded: this.refundedOf(rq.id).toString(), refundWaiting: this.waitingOf(rq.id).toString(), payer: rq.payer || '', link: (site || '') + (String(site || '').indexOf('?') < 0 ? '?pay=' : '&pay=') + rq.id };
  }
  op_request(a) {
    const m = this.me(a.uid); if (!m || !m.verified) return this.out({ error: 'not-ready', detail: 'Finish your business profile and verify your wallet first.' }, 403);
    if (!this.limit('rq:' + a.uid, 600, 3600000)) return this.out({ error: 'slow-down' }, 429);
    const cents = parseCents(a.amount); if (cents == null) return this.out({ error: 'bad-amount', detail: 'Amount must be between $0.50 and $100,000.00, with at most 2 decimals.' }, 400);
    const r = this.makeRequest(m, cents, { invoice: a.invoice, note: a.note, expiresMin: a.expiresMin, idem: clean(a.idempotencyKey, 64), source: a.viaKey ? 'api' : 'portal', by: a.by, customer: a.customer });
    return this.out({ ok: true, existing: r.existing, request: this.view(r.rq, m, a.site) });
  }
  op_open(a) {
    const m = HANDLE.test(a.u) ? this.byHandle(a.u) : null; if (!m || !m.verified) return this.out({ error: 'not-found', detail: 'No verified business has that name.' }, 404);
    if (!this.limit('open:' + a.ip, 30, 3600000) || !this.limit('openm:' + m.uid, 400, 3600000)) return this.out({ error: 'slow-down', detail: 'Too many requests. Try again later.' }, 429);
    const cents = parseCents(a.amount); if (cents == null) return this.out({ error: 'bad-amount', detail: 'Enter an amount between $0.50 and $100,000.00.' }, 400);
    const r = this.makeRequest(m, cents, { source: 'qr', expiresMin: 30, by: 'Customer QR' });
    return this.out({ ok: true, request: this.view(r.rq, m, a.site) });
  }
  op_cancel(a) {
    const rq = this.sql.exec('SELECT * FROM requests WHERE id=? AND uid=?', clean(a.id, 40), a.uid).toArray()[0]; if (!rq) return this.out({ error: 'not-found' }, 404);
    if (rq.status !== 'open' && rq.status !== 'expired') return this.out({ error: 'too-late', detail: 'This request already has a payment on its way, so it cannot be cancelled.' }, 409);
    this.sql.exec("UPDATE requests SET status='cancelled' WHERE id=?", rq.id); this.event(rq, 'cancelled'); return this.out({ ok: true });
  }
  op_list(a) {
    const m = this.me(a.uid); if (!m) return this.out({ ok: true, requests: [] });
    const rows = this.sql.exec('SELECT * FROM requests WHERE uid=? ORDER BY created DESC LIMIT 100', a.uid).toArray();
    return this.out({ ok: true, requests: rows.map((r) => this.view(r, m, a.site)) });
  }
  async op_get(a) {
    const rq = this.sql.exec('SELECT * FROM requests WHERE id=?', a.id).toArray()[0]; if (!rq) return this.out({ error: 'not-found', detail: 'This payment request was not found.' }, 404);
    const m = this.me(rq.uid), r2 = await this.refresh(rq, m, a.env);
    const v = this.view(r2, m, ''); delete v.link; delete v.by; delete v.customer; delete v.refunded; delete v.refundWaiting; delete v.payer; return this.out({ ok: true, request: v });
  }
  async op_report(a) {
    const rq = this.sql.exec('SELECT * FROM requests WHERE id=?', a.id).toArray()[0]; if (!rq) return this.out({ error: 'not-found' }, 404);
    if (!/^[1-9A-HJ-NP-Za-km-z]{80,90}$/.test(a.signature || '')) return this.out({ error: 'bad-signature' }, 400);
    if (!this.limit('rep:' + a.ip, 60, 3600000)) return this.out({ error: 'slow-down' }, 429);
    if (!rq.sig && (rq.status === 'open' || rq.status === 'expired' || rq.status === 'mismatch')) this.sql.exec('UPDATE requests SET sig=? WHERE id=?', a.signature, rq.id);   // a hint only; it is checked on-chain below
    const m = this.me(rq.uid), r2 = await this.refresh(this.sql.exec('SELECT * FROM requests WHERE id=?', rq.id).toArray()[0], m, a.env);
    return this.out({ ok: true, status: r2.status });
  }

  // Look at the chain and move the request forward. Nothing is ever marked paid on the customer's word alone.
  async refresh(rq, m, env) {
    if (!m || ['cancelled', 'finalized', 'failed'].indexOf(rq.status) >= 0 || !env || !env.SOLANA_RPC) return rq;
    if (now() - (rq.checked || 0) < 1500) return rq;
    this.sql.exec('UPDATE requests SET checked=? WHERE id=?', now(), rq.id);
    let sig = rq.sig; const hinted = !!sig;   // a signature sent in by a visitor is only a hint
    try {
      if (!sig) { const l = await rpc(env, 'getSignaturesForAddress', [rq.ref, { limit: 5, commitment: 'confirmed' }]); const hit = (l || []).filter((x) => !x.err)[0]; sig = hit ? hit.signature : ''; }
      if (!sig) {
        if (rq.status === 'open' && rq.expires < now()) { this.sql.exec("UPDATE requests SET status='expired' WHERE id=?", rq.id); rq.status = 'expired'; this.event(rq, 'expired'); }
        return rq;
      }
      const st = await rpc(env, 'getSignatureStatuses', [[sig], { searchTransactionHistory: true }]), s = st && st.value && st.value[0];
      if (!s) return rq;                                                                       // not on the chain (yet)
      if (s.err && hinted) { this.sql.exec('UPDATE requests SET sig=NULL WHERE id=?', rq.id); return rq; }   // a hint that failed must never close the request
      if (s.err) { this.sql.exec("UPDATE requests SET status='failed', sig=? WHERE id=?", sig, rq.id); rq.status = 'failed'; this.event(rq, 'failed'); return rq; }
      if (s.confirmationStatus !== 'confirmed' && s.confirmationStatus !== 'finalized') return rq;
      const tx = await rpc(env, 'getTransaction', [sig, { encoding: 'jsonParsed', commitment: 'confirmed', maxSupportedTransactionVersion: 0 }]);
      const v = verifyTx(tx, { mint: MINT, merchantWallet: rq.wallet, ref: rq.ref, gross: rq.units });
      if (!v.ok && hinted) { this.sql.exec('UPDATE requests SET sig=NULL WHERE id=?', rq.id); return rq; }   // a hint that does not pay this request is thrown away; the chain is searched again
      if (!v.ok) { this.sql.exec("UPDATE requests SET status='mismatch', issue=?, sig=? WHERE id=?", v.error, sig, rq.id); rq.status = 'mismatch'; rq.issue = v.error; return rq; }
      const next = s.confirmationStatus === 'finalized' ? 'finalized' : 'confirmed';
      if (rq.status !== next && !(rq.status === 'finalized')) {
        const firstPaid = rq.status !== 'confirmed' && rq.status !== 'finalized';   // the first time this request counts as paid
        this.sql.exec('UPDATE requests SET status=?, sig=?, payer=?, m_units=?, f_units=?, s_units=?, issue=NULL, confirmed_at=COALESCE(confirmed_at,?), finalized_at=CASE WHEN ?=\'finalized\' THEN ? ELSE finalized_at END WHERE id=?',
          next, sig, v.payer, v.merchantUnits.toString(), v.feeUnits.toString(), v.startupUnits.toString(), now(), next, now(), rq.id);
        rq = this.sql.exec('SELECT * FROM requests WHERE id=?', rq.id).toArray()[0];
        this.event(rq, next); await this.queueHook(m, rq, 'payment.' + next);
        if (firstPaid) await this.alertOwner(env, rq);
      }
    } catch (e) { /* the chain or the network was busy: the next look will try again */ }
    return this.sql.exec('SELECT * FROM requests WHERE id=?', rq.id).toArray()[0] || rq;
  }

  // ---- refunds (managers and owners) ----
  // Only refunds that were really sent (confirmed on the chain) count as refunded. A refund that was started but not approved is "waiting", not refunded.
  refundedOf(reqId) { const r = this.sql.exec("SELECT units FROM refunds WHERE req=? AND status='sent'", reqId).toArray(); return r.reduce((n, x) => n + BigInt(x.units), 0n); }
  waitingOf(reqId) { const r = this.sql.exec("SELECT units FROM refunds WHERE req=? AND status='open'", reqId).toArray(); return r.reduce((n, x) => n + BigInt(x.units), 0n); }
  refundView(rf, site) {
    const amt = (Number(rf.units) / 1e6).toFixed(2), q = this.sql.exec('SELECT invoice FROM requests WHERE id=?', rf.req).toArray()[0];
    // The business opens this link in VyqilPay and approves with its own wallet. It is a normal VyqilPay transfer: VyqilPay pays the network fee and adds 1% on top.
    return { id: rf.id, request: rf.req, units: rf.units, amount: amt, reason: rf.reason, status: rf.status, by: rf.by, createdAt: rf.created, to: rf.to_wallet, from: rf.from_wallet, invoice: q ? q.invoice : '', signature: rf.sig || '',
      link: (site || '') + (String(site || '').indexOf('?') < 0 ? '?refund=' : '&refund=') + rf.id };
  }
  // The refund is sent from the business's own wallet (VyqilPay never holds money). We confirm it on the chain before calling it sent.
  async settleRefund(rf, m, env, sig, needRef) {
    const st = await rpc(env, 'getSignatureStatuses', [[sig], { searchTransactionHistory: true }]), s = st && st.value && st.value[0];
    if (!s) return { ok: false, error: 'not-found', detail: 'That transaction is not on the Solana network yet.' };
    if (s.err) return { ok: false, error: 'failed', detail: 'That transaction failed.' };
    if (s.confirmationStatus !== 'confirmed' && s.confirmationStatus !== 'finalized') return { ok: false, error: 'wait', detail: 'Still confirming. Try again in a few seconds.' };
    const tx = await rpc(env, 'getTransaction', [sig, { encoding: 'jsonParsed', commitment: 'confirmed', maxSupportedTransactionVersion: 0 }]);
    if (!needRef && (!tx || !tx.blockTime || tx.blockTime * 1000 < rf.created - 60000)) return { ok: false, error: 'too-old', detail: 'That transaction happened before this refund was created.' };
    const v = verifyRefund(tx, { mint: MINT, from: rf.from_wallet, to: rf.to_wallet, units: rf.units, ref: needRef ? rf.ref : '' });
    if (!v.ok) return { ok: false, error: v.error, detail: 'That transaction does not match this refund (' + v.error + ').' };
    this.sql.exec("UPDATE refunds SET status='sent', sig=? WHERE id=? AND status='open'", sig, rf.id);
    return { ok: true };
  }
  async refreshRefund(rf, m, env) {
    if (rf.status !== 'open' || !env || !env.SOLANA_RPC || now() - (rf.checked || 0) < 3000) return rf;
    this.sql.exec('UPDATE refunds SET checked=? WHERE id=?', now(), rf.id);
    try {
      const l = await rpc(env, 'getSignaturesForAddress', [rf.ref, { limit: 5, commitment: 'confirmed' }]); const hit = (l || []).filter((x) => !x.err)[0];
      if (hit) await this.settleRefund(rf, m, env, hit.signature, true);
    } catch (e) { /* try again next time */ }
    return this.sql.exec('SELECT * FROM refunds WHERE id=?', rf.id).toArray()[0] || rf;
  }
  async op_refund(a) {
    const m = this.me(a.uid); if (!m) return this.out({ error: 'no-profile' }, 400);
    const act = a.action || 'list';
    if (act === 'list') {
      const rows = a.requestId ? this.sql.exec('SELECT * FROM refunds WHERE uid=? AND req=? ORDER BY created DESC LIMIT 50', a.uid, clean(a.requestId, 40)).toArray() : this.sql.exec('SELECT * FROM refunds WHERE uid=? ORDER BY created DESC LIMIT 100', a.uid).toArray();
      const out = []; for (const r of rows) out.push(this.refundView(r, a.site));
      return this.out({ ok: true, refunds: out });
    }
    if (act === 'create') {
      if (!this.limit('rf:' + a.uid, 60, 3600000)) return this.out({ error: 'slow-down' }, 429);
      const rq = this.sql.exec('SELECT * FROM requests WHERE id=? AND uid=?', clean(a.requestId, 40), a.uid).toArray()[0]; if (!rq) return this.out({ error: 'not-found', detail: 'That payment was not found.' }, 404);
      if (rq.status !== 'confirmed' && rq.status !== 'finalized') return this.out({ error: 'not-paid', detail: 'Only a paid sale can be refunded.' }, 400);
      if (!rq.payer) return this.out({ error: 'no-payer', detail: 'This sale has no customer wallet on record.' }, 400);
      const cents = /^\d{1,9}(\.\d{1,2})?$/.test(String(a.amount == null ? '' : a.amount).trim()) ? Math.round(parseFloat(a.amount) * 100) : 0;
      if (cents < 1) return this.out({ error: 'bad-amount', detail: 'Enter the refund amount, for example 5.00.' }, 400);
      const units = BigInt(cents) * 10000n, left = BigInt(rq.units) - this.refundedOf(rq.id);
      if (this.sql.exec("SELECT 1 FROM refunds WHERE req=? AND status='open'", rq.id).toArray().length) return this.out({ error: 'refund-open', detail: 'A refund for this sale is already waiting. Finish or cancel it first.' }, 409);
      if (units > left) return this.out({ error: 'too-much', detail: 'You can refund at most $' + (Number(left) / 1e6).toFixed(2) + ' more on this sale.' }, 400);
      const id = rid(); this.sql.exec("INSERT INTO refunds (id, req, uid, ref, units, reason, by, status, to_wallet, from_wallet, created) VALUES (?,?,?,?,?,?,?,'open',?,?,?)", id, rq.id, a.uid, b58enc(rand(32)), units.toString(), clean(a.reason, 140), clean(a.by, 60), rq.payer, m.wallet, now());
      this.event(rq, 'refund-started');
      return this.out({ ok: true, refund: this.refundView(this.sql.exec('SELECT * FROM refunds WHERE id=?', id).toArray()[0], a.site) });
    }
    const rf = this.sql.exec('SELECT * FROM refunds WHERE id=? AND uid=?', clean(a.id, 40), a.uid).toArray()[0]; if (!rf) return this.out({ error: 'not-found' }, 404);
    if (act === 'cancel') { if (rf.status !== 'open') return this.out({ error: 'too-late', detail: 'This refund is already ' + rf.status + '.' }, 409); this.sql.exec("UPDATE refunds SET status='cancelled' WHERE id=?", rf.id); return this.out({ ok: true }); }
    if (act === 'report') {
      if (rf.status !== 'open') return this.out({ ok: true, refund: this.refundView(rf, a.site) });
      const sig = clean(a.signature, 100); if (!/^[1-9A-HJ-NP-Za-km-z]{80,90}$/.test(sig)) return this.out({ error: 'bad-signature', detail: 'That does not look like a transaction ID.' }, 400);
      if (this.sql.exec('SELECT 1 FROM refunds WHERE sig=? AND id!=?', sig, rf.id).toArray().length || this.sql.exec('SELECT 1 FROM requests WHERE sig=?', sig).toArray().length) return this.out({ error: 'used', detail: 'That transaction was already used.' }, 409);
      let r; try { r = await this.settleRefund(rf, m, a.env, sig, false); } catch (e) { return this.out({ error: 'busy', detail: 'Could not check the network. Try again.' }, 502); }
      if (!r.ok) return this.out({ error: r.error, detail: r.detail }, 400);
      return this.out({ ok: true, refund: this.refundView(this.sql.exec('SELECT * FROM refunds WHERE id=?', rf.id).toArray()[0], a.site) });
    }
    return this.out({ error: 'bad-action' }, 400);
  }
  // Public, like the customer's payment page: the long random id is the key. The app asks for the refund, then tells us the transaction; we check the chain ourselves.
  // Public: a customer's app asks which of its own payments (by transaction ID) were refunded. Only totals and times come back.
  op_refunds_bysig(a) {
    if (!this.limit('rfs:' + a.ip, 240, 3600000)) return this.out({ error: 'slow-down' }, 429);
    const sigs = String(a.sigs || '').split(',').map((x) => x.trim()).filter((x) => /^[1-9A-HJ-NP-Za-km-z]{80,90}$/.test(x)).slice(0, 20), out = {};
    for (const sg of sigs) {
      const rq = this.sql.exec('SELECT id, uid FROM requests WHERE sig=?', sg).toArray()[0]; if (!rq) continue;
      const rows = this.sql.exec("SELECT units, created FROM refunds WHERE req=? AND status='sent' ORDER BY created", rq.id).toArray(); if (!rows.length) continue;
      const m = this.me(rq.uid);
      out[sg] = { refunded: rows.reduce((n, x) => n + BigInt(x.units), 0n).toString(), items: rows.map((x) => ({ units: x.units, at: x.created })), businessName: m ? m.name : '' };
    }
    return this.out({ ok: true, refunds: out });
  }
  op_refund_get(a) {
    const rf = this.sql.exec('SELECT * FROM refunds WHERE id=?', clean(a.id, 40)).toArray()[0]; if (!rf) return this.out({ error: 'not-found', detail: 'This refund was not found.' }, 404);
    const m = this.me(rf.uid), v = this.refundView(rf, ''); delete v.link; delete v.by; delete v.reason; delete v.request; return this.out({ ok: true, refund: Object.assign(v, { businessName: m ? m.name : '' }) });
  }
  async op_refund_apireport(a) {
    const rf = this.sql.exec('SELECT * FROM refunds WHERE id=?', clean(a.id, 40)).toArray()[0]; if (!rf) return this.out({ error: 'not-found' }, 404);
    if (!this.limit('rfr:' + a.ip, 60, 3600000)) return this.out({ error: 'slow-down' }, 429);
    const sig = clean(a.signature, 100); if (!/^[1-9A-HJ-NP-Za-km-z]{80,90}$/.test(sig)) return this.out({ error: 'bad-signature' }, 400);
    if (rf.status !== 'open') return this.out({ ok: true, status: rf.status });
    if (this.sql.exec('SELECT 1 FROM refunds WHERE sig=? AND id!=?', sig, rf.id).toArray().length || this.sql.exec('SELECT 1 FROM requests WHERE sig=?', sig).toArray().length) return this.out({ error: 'used' }, 409);
    const m = this.me(rf.uid); if (!m) return this.out({ error: 'not-found' }, 404);
    let r; try { r = await this.settleRefund(rf, m, a.env, sig, false); } catch (e) { return this.out({ error: 'busy' }, 502); }
    return this.out({ ok: true, status: r.ok ? 'sent' : 'open' });
  }

  // ---- staff: cashier < manager < owner ----
  op_staff(a) {
    const m = this.me(a.uid); if (!m) return this.out({ error: 'no-profile' }, 400);
    const act = a.action || 'list', R = RANK[a.role], rows = () => this.sql.exec('SELECT email, name, role, uid FROM staff WHERE merchant=? ORDER BY created', a.uid).toArray();
    if (act === 'list') return this.out({ ok: true, staff: rows().map((x) => ({ email: x.email, name: x.name, role: x.role, joined: !!x.uid })) });
    const email = clean(a.email, 80).toLowerCase(); if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) return this.out({ error: 'bad-email', detail: 'Enter a valid email address.' }, 400);
    const deny = (d) => this.out({ error: 'not-allowed', detail: d || 'Only the owner can do this.' }, 403);
    const cur = this.sql.exec('SELECT * FROM staff WHERE email=?', email).toArray()[0];
    if (act === 'add') {
      const role = a.newRole === 'manager' ? 'manager' : 'cashier'; if (role === 'manager' && R < 3) return deny('Only the owner can add a manager directly. Add them as a cashier, then promote them.');
      if (cur) return cur.merchant === a.uid ? this.out({ ok: true, already: true }) : this.out({ error: 'exists', detail: 'That email already works for another business.' }, 409);
      if (rows().length >= 25) return this.out({ error: 'too-many', detail: 'You can have up to 25 staff.' }, 400);
      this.sql.exec('INSERT INTO staff (email, merchant, uid, name, role, created) VALUES (?,?,?,?,?,?)', email, a.uid, null, clean(a.name, 40), role, now()); return this.out({ ok: true });
    }
    if (!cur || cur.merchant !== a.uid) return this.out({ error: 'not-found', detail: 'That person is not on your team.' }, 404);
    if (cur.uid && cur.uid === a.actorUid) return deny('You cannot change your own role.');
    if (act === 'role') {
      const to = a.newRole === 'manager' ? 'manager' : 'cashier';
      if (cur.role === 'manager' && R < 3) return deny('Only the owner can change a manager.');
      this.sql.exec('UPDATE staff SET role=? WHERE email=?', to, email); return this.out({ ok: true });   // a manager can promote a cashier to manager
    }
    if (act === 'remove') { if (cur.role === 'manager' && R < 3) return deny('Only the owner can remove a manager.'); this.sql.exec('DELETE FROM staff WHERE email=?', email); return this.out({ ok: true }); }
    return this.out({ error: 'bad-action' }, 400);
  }
  // Owner only. Open requests are cancelled, keys, staff and the webhook are removed, the business name is freed. Past sales stay on record.
  op_delete(a) {
    const m = this.me(a.uid); if (!m) return this.out({ error: 'no-profile' }, 400);
    if (clean(a.confirm, 40).toLowerCase() !== m.handle) return this.out({ error: 'confirm', detail: 'Type your business username exactly to confirm.' }, 400);
    this.sql.exec("UPDATE requests SET status='cancelled' WHERE uid=? AND status IN ('open','expired')", a.uid);
    this.sql.exec("UPDATE refunds SET status='cancelled' WHERE uid=? AND status='open'", a.uid);
    this.sql.exec("UPDATE deliveries SET state='dropped' WHERE uid=? AND state='queued'", a.uid);
    this.sql.exec('DELETE FROM apikeys WHERE uid=?', a.uid); this.sql.exec('DELETE FROM staff WHERE merchant=?', a.uid); this.sql.exec('DELETE FROM challenges WHERE uid=?', a.uid); this.sql.exec('DELETE FROM merchants WHERE uid=?', a.uid);
    return this.out({ ok: true });
  }

  // ---- API keys and webhooks ----
  op_apikey(a) {
    const n = this.sql.exec('SELECT COUNT(*) AS n FROM apikeys WHERE uid=?', a.uid).toArray()[0].n; if (n >= 5) return this.out({ error: 'too-many', detail: 'You can have up to 5 keys. Revoke one first.' }, 400);
    const key = 'vqk_live_' + b58enc(rand(24)).replace(/[^A-Za-z0-9]/g, 'x');
    return crypto.subtle.digest('SHA-256', new TextEncoder().encode(key)).then((h) => { this.sql.exec('INSERT INTO apikeys VALUES (?,?,?,?,NULL)', hex(new Uint8Array(h)), a.uid, clean(a.label, 40) || 'Key', now()); return this.out({ ok: true, key: key, note: 'Copy this now. We store only a fingerprint and cannot show it again.' }); });
  }
  op_apikey_revoke(a) { this.sql.exec('DELETE FROM apikeys WHERE uid=? AND substr(hash,1,6)=?', a.uid, clean(a.id, 6)); return this.out({ ok: true }); }
  op_webhook(a) {
    const u = clean(a.url, 300);
    if (u) { let p; try { p = new URL(u); } catch (e) { return this.out({ error: 'bad-url', detail: 'Enter a full https:// address.' }, 400); }
      if (p.protocol !== 'https:' || /^(localhost|\d+\.\d+\.\d+\.\d+|\[.*\])$/.test(p.hostname) || /\.(local|internal)$/.test(p.hostname)) return this.out({ error: 'bad-url', detail: 'The webhook address must be a public https:// address.' }, 400); }
    const m = this.me(a.uid); const secret = (u && (!m.hook_secret || a.rotate)) ? 'whsec_' + hex(rand(24)) : m.hook_secret;
    this.sql.exec('UPDATE merchants SET hook_url=?, hook_secret=? WHERE uid=?', u || null, u ? secret : null, a.uid);
    return this.out({ ok: true, secret: (u && (!m.hook_secret || a.rotate)) ? secret : '' });
  }
  // Phone alert to the business owner: "Payment confirmed". Fixed wording, no amount, name or note. Asks the vyqil-pay worker (service binding PAY),
  // which sends it to the phones the owner turned alerts on for. Never allowed to hold up or break a payment.
  async alertOwner(env, rq) {
    if (!env || !env.PAY) return;
    try { await Promise.race([env.PAY.fetch('https://merchant-internal/biz/confirmed', { method: 'POST', body: JSON.stringify({ toUid: rq.uid, req: rq.id }) }), new Promise((r) => setTimeout(r, 3000))]); } catch (e) { /* best effort */ }
  }
  // Signed, retried, one delivery per event. Receivers dedupe on event id.
  async queueHook(m, rq, type) {
    if (!m || !m.hook_url) return;
    const evId = 'evt_' + rq.id + '_' + type.replace('payment.', ''), s = split(rq.units);
    const body = JSON.stringify({ id: evId, type: type, created: Math.floor(now() / 1000), data: { request_id: rq.id, order_id: rq.invoice || '', status: rq.status, gross_usdc: (Number(rq.units) / 1e6).toFixed(2), vyqil_fee_usdc: (Number(rq.f_units || s.fee.toString()) / 1e6).toFixed(2), merchant_net_usdc: (Number(rq.m_units || s.net.toString()) / 1e6).toFixed(2), transaction_signature: rq.sig, network: 'solana', asset: 'USDC' } });
    this.sql.exec('INSERT INTO deliveries (uid, url, body, next_at) VALUES (?,?,?,?)', m.uid, m.hook_url, body, now());
    await this.pump();
  }
  async pump() {
    const rows = this.sql.exec("SELECT * FROM deliveries WHERE state='queued' AND next_at<=? ORDER BY id LIMIT 10", now()).toArray();
    for (const d of rows) {
      const m = this.me(d.uid), secret = m && m.hook_secret; if (!secret) { this.sql.exec("UPDATE deliveries SET state='dropped' WHERE id=?", d.id); continue; }
      const t = Math.floor(now() / 1000); let ok = false, why = '';
      try { const r = await fetch(d.url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Vyqil-Signature': 't=' + t + ',v1=' + await hmacHex(secret, t + '.' + d.body) }, body: d.body, redirect: 'manual' }); ok = r.status >= 200 && r.status < 300; why = 'HTTP ' + r.status; } catch (e) { why = 'no response'; }
      const left = [60000, 300000, 1800000, 7200000, 43200000], n = d.attempts + 1;
      if (ok) this.sql.exec("UPDATE deliveries SET state='sent', attempts=?, last=? WHERE id=?", n, why, d.id);
      else if (n > left.length) this.sql.exec("UPDATE deliveries SET state='failed', attempts=?, last=? WHERE id=?", n, why, d.id);
      else this.sql.exec('UPDATE deliveries SET attempts=?, last=?, next_at=? WHERE id=?', n, why, now() + left[n - 1], d.id);
    }
    const nx = this.sql.exec("SELECT MIN(next_at) AS t FROM deliveries WHERE state='queued'").toArray()[0];
    if (nx && nx.t) await this.state.storage.setAlarm(Math.max(nx.t, now() + 1000));
  }
  async alarm() { await this.pump(); }

  // ---- statements ----
  async op_statement(a) {
    const m = this.me(a.uid); if (!m) return this.out({ error: 'no-profile' }, 400);
    let from = 0, to = 9e15; const mm = /^(\d{4})-(\d{2})$/.exec(a.month || ''); if (mm) { from = Date.UTC(+mm[1], +mm[2] - 1, 1); to = Date.UTC(+mm[1], +mm[2], 1); }
    // look at anything still waiting on the chain so the statement is current
    const open = this.sql.exec("SELECT * FROM requests WHERE uid=? AND status IN ('open','expired','confirmed','mismatch') AND created>=? AND created<? LIMIT 40", a.uid, from, to).toArray();
    for (const r of open) await this.refresh(r, m, a.env);
    const rows = this.sql.exec("SELECT * FROM requests WHERE uid=? AND created>=? AND created<? ORDER BY created", a.uid, from, to).toArray();
    const q = (s) => '"' + String(s == null ? '' : s).replace(/"/g, '""') + '"', usd = (u) => (Number(u || 0) / 1e6).toFixed(2);
    const head = ['Date (UTC)', 'Request ID', 'Order / invoice', 'Status', 'Gross sale (USDC)', 'Vyqil fee 2% (USDC)', 'One-time account startup fee (USDC)', 'You received (USDC)', 'Refunded (USDC)', 'Transaction'];
    const lines = [head.join(',')]; let g = 0n, f = 0n, n = 0n;
    rows.forEach((r) => { const paid = r.status === 'confirmed' || r.status === 'finalized'; const fee = paid ? BigInt(r.f_units || 0) - BigInt(r.s_units || 0) : 0n; if (paid) { g += BigInt(r.units); f += BigInt(r.f_units || 0); n += BigInt(r.m_units || 0); }
      lines.push([q(new Date(r.created).toISOString().slice(0, 19).replace('T', ' ')), q(r.id), q(r.invoice), q(r.status), paid ? usd(r.units) : '', paid ? usd(fee) : '', paid ? usd(r.s_units) : '', paid ? usd(r.m_units) : '', paid ? usd(this.refundedOf(r.id).toString()) : '', q(paid ? r.sig : '')].join(',')); });
    lines.push(['', '', '', q('TOTAL (paid only)'), usd(g), '', '', usd(n), '', ''].join(','));
    return this.out({ ok: true, csv: lines.join('\r\n') + '\r\n' });
  }
}
