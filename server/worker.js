// MILKEYS server - Cloudflare Worker (free plan) + D1 database.
// Bindings: D1 database -> variable "DB"; secrets "BOT_TOKEN" (token of @milkeys_app_bot) and "ADMIN_KEY" (admin panel key).
// POST /admin/grant  (header X-Admin-Key) body {"to":"@username or Telegram ID","ton":10,"note":"..."} -> TON delivered on the player's next /sync
// GET  /admin/grants (header X-Admin-Key) -> last 100 grants
// GET  /setup  -> registers this Worker as the bot webhook (open once after deploy)
// POST /bot    -> Telegram webhook: /start sends picture + text + "Открыть MILKEYS" button
// GET  /admin/promos, POST /admin/promo {code,type:'ton'|'stars',val,max,exp}, POST /admin/promo/toggle {code}, POST /admin/promo/delete {code}
// POST /admin/config {cfg} -> odds for all players; GET /config -> current odds (public)
// POST /promo  -> body {initData | device, code}; redeems a promo code once per Telegram account (or per browser outside Telegram)
// POST /sync   -> body {"initData": Telegram.WebApp.initData, "code": "<local ref code>"}; verifies Telegram data,
//                 registers the user once and credits the inviter (start_param "ref_CODE") only for brand-new users.
const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, X-Admin-Key' };
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...CORS, 'Content-Type': 'application/json; charset=utf-8' } });
const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
async function hmac(key, msg) {
  const k = await crypto.subtle.importKey('raw', typeof key === 'string' ? enc.encode(key) : key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return crypto.subtle.sign('HMAC', k, enc.encode(msg));
}
async function verify(initData, token, maxAgeSec = 86400) {
  if (!initData || !token) return null;
  const p = new URLSearchParams(initData);
  const hash = p.get('hash');
  if (!hash) return null;
  p.delete('hash');
  const dcs = [...p.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([k, v]) => k + '=' + v).join('\n');
  const secret = await hmac('WebAppData', token);
  if (hex(await hmac(secret, dcs)) !== hash) return null;
  const age = Date.now() / 1000 - Number(p.get('auth_date') || 0);
  if (!(age < maxAgeSec)) return null;
  return p;
}
const clean = (s) => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 16);
function genCode() {
  const A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  return [...crypto.getRandomValues(new Uint8Array(8))].map((x) => A[x % A.length]).join('');
}
let schemaReady = false;
async function schema(env) {
  if (schemaReady) return;
  for (const sql of [
    'CREATE TABLE IF NOT EXISTS users (uid TEXT PRIMARY KEY, code TEXT UNIQUE, ref_by TEXT, name TEXT, username TEXT, created INTEGER, seen INTEGER, state TEXT)',
    'CREATE TABLE IF NOT EXISTS refs (code TEXT, uid TEXT, name TEXT, t INTEGER, PRIMARY KEY (code, uid))',
    'CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)',
    'CREATE TABLE IF NOT EXISTS grants (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, ton REAL, stars INTEGER, note TEXT, created INTEGER, claimed_by TEXT, claimed INTEGER)',
    'CREATE INDEX IF NOT EXISTS grants_target ON grants (target, claimed)',
    'CREATE TABLE IF NOT EXISTS promos (code TEXT PRIMARY KEY, type TEXT, val REAL, max INTEGER DEFAULT 0, used INTEGER DEFAULT 0, exp INTEGER DEFAULT 0, off INTEGER DEFAULT 0, created INTEGER, note TEXT)',
    'CREATE TABLE IF NOT EXISTS promo_uses (code TEXT, uid TEXT, t INTEGER, PRIMARY KEY (code, uid))',
  ]) await env.DB.prepare(sql).run();
  schemaReady = true;
}
const userName = (u) => String((u && (u.first_name || u.username)) || 'Друг').slice(0, 32);
// registers a brand-new Telegram user; credits the inviter if refCode belongs to someone else
async function register(env, user, wantCode, refCode) {
  const uid = String(user.id);
  let code = clean(wantCode);
  if (code.length < 4 || (await env.DB.prepare('SELECT 1 FROM users WHERE code=?').bind(code).first())) {
    do { code = genCode(); } while (await env.DB.prepare('SELECT 1 FROM users WHERE code=?').bind(code).first());
  }
  let refBy = null;
  if (refCode) {
    const owner = await env.DB.prepare('SELECT uid FROM users WHERE code=?').bind(refCode).first();
    if (owner && owner.uid !== uid) refBy = refCode;
  }
  const ins = await env.DB.prepare('INSERT OR IGNORE INTO users (uid, code, ref_by, name, username, created, seen) VALUES (?, ?, ?, ?, ?, ?, ?)').bind(uid, code, refBy, userName(user), uname(user), Date.now(), Date.now()).run();
  const created = ins && ins.meta ? ins.meta.changes > 0 : true;
  if (created && refBy) await env.DB.prepare('INSERT OR IGNORE INTO refs (code, uid, name, t) VALUES (?, ?, ?, ?)').bind(refBy, uid, userName(user), Date.now()).run();
  return created;
}
const uname = (u) => (u && u.username ? '@' + String(u.username).toLowerCase() : null);
const normTarget = (s) => { s = String(s || '').trim(); const t = s.replace(/^https?:\/\/t\.me\//i, '').replace(/^@/, ''); if (/^\d{3,15}$/.test(t)) return t; if (/^[A-Za-z][A-Za-z0-9_]{3,31}$/.test(t)) return '@' + t.toLowerCase(); return null; };
const isAdmin = (req, env) => !!env.ADMIN_KEY && req.headers.get('X-Admin-Key') === env.ADMIN_KEY;
const promoCode = (s) => { const c = String(s || '').trim().toUpperCase().replace(/\s+/g, ''); return /^[A-Z0-9_-]{3,24}$/.test(c) ? c : null; };
const CFG_KEYS = ['caseRTP', 'upEdge', 'upMax', 'gar', 'contractRTP', 'minesEdge', 'freeNft', 'crashEdge', 'crashMax'];
const readBody = async (req) => { try { return JSON.parse(await req.text()) || {}; } catch (e) { return {}; } };
async function getCfg(env) { const r = await env.DB.prepare('SELECT v FROM settings WHERE k=?').bind('cfg').first(); if (!r) return null; try { return JSON.parse(r.v); } catch (e) { return null; } }
// who is redeeming: verified Telegram user, or an anonymous browser id outside Telegram
async function whoAmI(env, body) {
  if (body.initData) {
    const v = await verify(String(body.initData), env.BOT_TOKEN, 7 * 86400);
    if (!v) return { error: 'bad_init_data' };
    let user = null;
    try { user = JSON.parse(v.get('user') || 'null'); } catch (e) {}
    if (!user || !user.id) return { error: 'no_user' };
    return { uid: String(user.id), user };
  }
  const d = String(body.device || '');
  if (!/^[a-z0-9]{12,40}$/.test(d)) return { error: 'no_user' };
  return { uid: 'd:' + d };
}
const refParam = (s) => { const m = String(s || '').match(/^ref_?([A-Za-z0-9]{3,16})$/); return m ? m[1].toUpperCase() : null; };

// ---- Telegram bot ----
const SITE = 'https://ximik5785-spec.github.io/giftverse/';
const START_PHOTO = SITE + 'assets/bot-start.jpg';
const START_TEXT = '<b>MILKEYS</b> — кейсы с подарками Telegram\n\n' +
  'Открывай кейсы, делай апгрейды и контракты, играй в мины и прокачивай Black Pass. ' +
  'Приглашай друзей: за 5 друзей открывается Referral Case.\n\n' +
  'Нажми кнопку ниже, чтобы открыть MILKEYS.';
async function hookSecret(token) { return hex(await crypto.subtle.digest('SHA-256', enc.encode('milkeys:' + token))).slice(0, 48); }
async function tg(env, method, body) {
  const r = await fetch('https://api.telegram.org/bot' + env.BOT_TOKEN + '/' + method, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  return r.json();
}
async function handleUpdate(env, upd) {
  const msg = upd && upd.message;
  if (!msg || !msg.chat || msg.chat.type !== 'private' || !msg.from) return;
  const text = String(msg.text || '');
  const ref = text.startsWith('/start') ? refParam(text.slice(6).trim()) : null;
  if (ref) {
    try {
      await schema(env);
      const known = await env.DB.prepare('SELECT 1 FROM users WHERE uid=?').bind(String(msg.from.id)).first();
      if (!known) await register(env, msg.from, '', ref);
    } catch (e) {}
  }
  const kb = { inline_keyboard: [[{ text: 'Открыть MILKEYS', web_app: { url: SITE } }]] };
  const r = await tg(env, 'sendPhoto', { chat_id: msg.chat.id, photo: START_PHOTO, caption: START_TEXT, parse_mode: 'HTML', reply_markup: kb });
  if (!r || !r.ok) await tg(env, 'sendMessage', { chat_id: msg.chat.id, text: START_TEXT, parse_mode: 'HTML', reply_markup: kb });
}

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    const url = new URL(req.url);
    if (req.method === 'GET' && url.pathname === '/setup') {
      if (!env.BOT_TOKEN) return json({ ok: false, error: 'no BOT_TOKEN' }, 500);
      if (env.DB) await schema(env);
      const r = await tg(env, 'setWebhook', { url: url.origin + '/bot', secret_token: await hookSecret(env.BOT_TOKEN), allowed_updates: ['message'], drop_pending_updates: true });
      return json({ ok: !!(r && r.ok), db: !!env.DB, webhook: url.origin + '/bot', telegram: r });
    }
    if (req.method === 'POST' && url.pathname === '/bot') {
      if (!env.BOT_TOKEN || req.headers.get('X-Telegram-Bot-Api-Secret-Token') !== (await hookSecret(env.BOT_TOKEN))) return new Response('forbidden', { status: 403 });
      let upd = null;
      try { upd = await req.json(); } catch (e) {}
      try { await handleUpdate(env, upd); } catch (e) {}
      return new Response('ok');
    }
    if (url.pathname.startsWith('/admin/')) {
      if (!env.DB) return json({ ok: false, error: 'not_configured' }, 500);
      if (!isAdmin(req, env)) return json({ ok: false, error: 'bad_admin_key' }, 401);
      await schema(env);
      if (req.method === 'POST' && url.pathname === '/admin/grant') {
        let b = {};
        try { b = JSON.parse(await req.text()); } catch (e) {}
        const target = normTarget(b.to);
        const ton = Math.round(Number(b.ton || 0) * 100) / 100;
        const stars = Math.round(Number(b.stars || 0));
        if (!target) return json({ ok: false, error: 'bad_target' }, 400);
        if (!(ton >= 0 && ton <= 1000000 && stars >= 0 && stars <= 10000000 && ton + stars > 0)) return json({ ok: false, error: 'bad_amount' }, 400);
        const note = String(b.note || '').slice(0, 80);
        await env.DB.prepare('INSERT INTO grants (target, ton, stars, note, created) VALUES (?, ?, ?, ?, ?)').bind(target, ton, stars, note, Date.now()).run();
        const known = target.startsWith('@') ? await env.DB.prepare('SELECT uid, name FROM users WHERE username=?').bind(target).first() : await env.DB.prepare('SELECT uid, name FROM users WHERE uid=?').bind(target).first();
        return json({ ok: true, target, ton, stars, known: !!known, name: known ? known.name : null });
      }
      if (req.method === 'GET' && url.pathname === '/admin/grants') {
        const l = await env.DB.prepare('SELECT g.id, g.target, g.ton, g.stars, g.note, g.created, g.claimed, g.claimed_by, u.name, u.username FROM grants g LEFT JOIN users u ON u.uid = g.claimed_by ORDER BY g.id DESC LIMIT 100').all();
        const users = await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first();
        return json({ ok: true, users: users ? users.n : 0, grants: l.results || [] });
      }
      if (req.method === 'GET' && url.pathname === '/admin/promos') {
        const l = await env.DB.prepare('SELECT code, type, val, max, used, exp, off, created, note FROM promos ORDER BY created DESC LIMIT 500').all();
        return json({ ok: true, promos: l.results || [] });
      }
      if (req.method === 'POST' && url.pathname === '/admin/promo') {
        const b = await readBody(req);
        const code = promoCode(b.code);
        if (!code) return json({ ok: false, error: 'bad_code' }, 400);
        const type = b.type === 'stars' ? 'stars' : 'ton';
        const val = type === 'stars' ? Math.round(Number(b.val || 0)) : Math.round(Number(b.val || 0) * 10000) / 10000;
        if (!(val > 0 && val <= 1000000)) return json({ ok: false, error: 'bad_amount' }, 400);
        const max = Math.max(0, Math.round(Number(b.max || 0)) || 0);
        const exp = Math.max(0, Math.round(Number(b.exp || 0)) || 0);
        const r = await env.DB.prepare('INSERT OR IGNORE INTO promos (code, type, val, max, used, exp, off, created, note) VALUES (?, ?, ?, ?, 0, ?, 0, ?, ?)').bind(code, type, val, max, exp, Date.now(), String(b.note || '').slice(0, 80)).run();
        if (r.meta && r.meta.changes === 0) return json({ ok: false, error: 'code_exists' }, 409);
        return json({ ok: true, code, type, val, max, exp });
      }
      if (req.method === 'POST' && url.pathname === '/admin/promo/toggle') {
        const code = promoCode((await readBody(req)).code);
        await env.DB.prepare('UPDATE promos SET off = 1 - COALESCE(off, 0) WHERE code=?').bind(code).run();
        return json({ ok: true });
      }
      if (req.method === 'POST' && url.pathname === '/admin/promo/delete') {
        const code = promoCode((await readBody(req)).code);
        await env.DB.prepare('DELETE FROM promos WHERE code=?').bind(code).run();
        await env.DB.prepare('DELETE FROM promo_uses WHERE code=?').bind(code).run();
        return json({ ok: true });
      }
      if (req.method === 'POST' && url.pathname === '/admin/config') {
        const b = await readBody(req);
        if (!b.cfg) { await env.DB.prepare('DELETE FROM settings WHERE k=?').bind('cfg').run(); return json({ ok: true, cfg: null }); }
        const o = {};
        for (const k of CFG_KEYS) { const n = Number(b.cfg[k]); if (Number.isFinite(n) && n >= 0) o[k] = n; }
        await env.DB.prepare('INSERT OR REPLACE INTO settings (k, v) VALUES (?, ?)').bind('cfg', JSON.stringify(o)).run();
        return json({ ok: true, cfg: o });
      }
      return json({ ok: false, error: 'not_found' }, 404);
    }
    if (req.method === 'GET' && url.pathname === '/config') {
      if (!env.DB) return json({ ok: true, cfg: null });
      await schema(env);
      return json({ ok: true, cfg: await getCfg(env) });
    }
    if (req.method === 'POST' && url.pathname === '/promo') {
      if (!env.DB || !env.BOT_TOKEN) return json({ ok: false, error: 'not_configured' }, 500);
      await schema(env);
      const body = await readBody(req);
      const me = await whoAmI(env, body);
      if (me.error) return json({ ok: false, error: me.error });
      const code = promoCode(body.code);
      const p = code ? await env.DB.prepare('SELECT * FROM promos WHERE code=?').bind(code).first() : null;
      if (!p) return json({ ok: false, error: 'promo_not_found' });
      if (p.off) return json({ ok: false, error: 'promo_off' });
      if (p.exp && Date.now() > p.exp) return json({ ok: false, error: 'promo_expired' });
      if (p.max && (p.used || 0) >= p.max) return json({ ok: false, error: 'promo_exhausted' });
      const ins = await env.DB.prepare('INSERT OR IGNORE INTO promo_uses (code, uid, t) VALUES (?, ?, ?)').bind(code, me.uid, Date.now()).run();
      if (ins.meta && ins.meta.changes === 0) return json({ ok: false, error: 'promo_used' });
      const up = await env.DB.prepare('UPDATE promos SET used = COALESCE(used, 0) + 1 WHERE code=? AND (COALESCE(max, 0) = 0 OR COALESCE(used, 0) < max)').bind(code).run();
      if (up.meta && up.meta.changes === 0) { await env.DB.prepare('DELETE FROM promo_uses WHERE code=? AND uid=?').bind(code, me.uid).run(); return json({ ok: false, error: 'promo_exhausted' }); }
      return json({ ok: true, code, type: p.type === 'stars' ? 'stars' : 'ton', val: p.val });
    }
    if (req.method === 'GET') return json({ ok: true, service: 'milkeys-api', ready: !!(env.DB && env.BOT_TOKEN && env.ADMIN_KEY) });
    if (req.method !== 'POST' || url.pathname !== '/sync') return json({ ok: false, error: 'not_found' }, 404);
    if (!env.DB || !env.BOT_TOKEN) return json({ ok: false, error: 'not_configured' }, 500);
    await schema(env);
    let body;
    try { body = JSON.parse(await req.text()); } catch (e) { return json({ ok: false, error: 'bad_json' }, 400); }
    const v = await verify(String(body.initData || ''), env.BOT_TOKEN);
    if (!v) return json({ ok: false, error: 'bad_init_data' }, 401);
    let user = null;
    try { user = JSON.parse(v.get('user') || 'null'); } catch (e) {}
    if (!user || !user.id) return json({ ok: false, error: 'no_user' }, 400);
    const uid = String(user.id);
    let row = await env.DB.prepare('SELECT code, ref_by FROM users WHERE uid=?').bind(uid).first();
    let isNew = false;
    if (!row) {
      isNew = await register(env, user, body.code, refParam(v.get('start_param')));
      row = await env.DB.prepare('SELECT code, ref_by FROM users WHERE uid=?').bind(uid).first();
    }
    const un = uname(user);
    await env.DB.prepare('UPDATE users SET name=?, username=?, seen=? WHERE uid=?').bind(userName(user), un, Date.now(), uid).run();
    // TON granted by the admin to this Telegram ID or @username: claim each grant exactly once
    const pend = await env.DB.prepare('SELECT id, ton, stars, note FROM grants WHERE claimed IS NULL AND (target=? OR target=?) ORDER BY id').bind(uid, un || '-').all();
    const grants = [];
    for (const g of pend.results || []) {
      const r = await env.DB.prepare('UPDATE grants SET claimed=?, claimed_by=? WHERE id=? AND claimed IS NULL').bind(Date.now(), uid, g.id).run();
      if (!r.meta || r.meta.changes > 0) grants.push({ id: g.id, ton: g.ton || 0, stars: g.stars || 0, note: g.note || '' });
    }
    const list = await env.DB.prepare('SELECT name, t FROM refs WHERE code=? ORDER BY t').bind(row.code).all();
    const refs = (list.results || []).map((r) => ({ n: r.name, t: r.t }));
    return json({ ok: true, code: row.code, invitedBy: row.ref_by || null, isNew, refs, grants });
  },
};
