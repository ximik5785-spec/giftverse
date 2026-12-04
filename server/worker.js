// MILKEYS referrals API - Cloudflare Worker (free plan).
// Bindings: KV namespace -> variable "DB"; secret "BOT_TOKEN" = token of @milkeys_app_bot.
// GET  /setup  -> registers this Worker as the bot webhook (run once after deploy)
// POST /bot    -> Telegram webhook: /start sends picture + text + Open MILKEYS button
// POST /sync  body: {"initData": Telegram.WebApp.initData, "code": "<local ref code>"}
// Verifies Telegram initData, registers the user once, and credits the inviter
// (start_param "ref_CODE") only the first time a Telegram user opens the app.
const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type' };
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
  const r = crypto.getRandomValues(new Uint8Array(8));
  return [...r].map((x) => A[x % A.length]).join('');
}

// ---- Telegram bot: /start -> picture + text + "Open MILKEYS" button ----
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
async function creditRefOnStart(env, user, payload) {
  const m = String(payload || '').match(/^ref_?([A-Za-z0-9]{3,16})$/);
  if (!m || !env.DB || !user || !user.id) return;
  const uid = String(user.id);
  if (await env.DB.get('t:' + uid)) return; // only brand-new users count
  const ref = m[1].toUpperCase();
  const owner = await env.DB.get('c:' + ref);
  let code = genCode();
  while (await env.DB.get('c:' + code)) code = genCode();
  await env.DB.put('t:' + uid, code);
  await env.DB.put('c:' + code, uid);
  if (owner && owner !== uid) {
    const n = String(user.first_name || user.username || 'Друг').slice(0, 32);
    await env.DB.put('r:' + ref + ':' + uid, '1', { metadata: { n, t: Date.now() } });
    await env.DB.put('b:' + uid, ref);
  }
}
async function handleUpdate(env, upd) {
  const msg = upd && upd.message;
  if (!msg || !msg.chat || msg.chat.type !== 'private') return;
  const text = String(msg.text || '');
  const payload = text.startsWith('/start') ? text.slice(6).trim() : '';
  if (payload) { try { await creditRefOnStart(env, msg.from, payload); } catch (e) {} }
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
      const r = await tg(env, 'setWebhook', { url: url.origin + '/bot', secret_token: await hookSecret(env.BOT_TOKEN), allowed_updates: ['message'], drop_pending_updates: true });
      return json({ ok: !!(r && r.ok), webhook: url.origin + '/bot', telegram: r });
    }
    if (req.method === 'POST' && url.pathname === '/bot') {
      if (!env.BOT_TOKEN || req.headers.get('X-Telegram-Bot-Api-Secret-Token') !== (await hookSecret(env.BOT_TOKEN))) return new Response('forbidden', { status: 403 });
      let upd = null;
      try { upd = await req.json(); } catch (e) {}
      try { await handleUpdate(env, upd); } catch (e) {}
      return new Response('ok');
    }
    if (req.method === 'GET') return json({ ok: true, service: 'milkeys-api', ready: !!(env.DB && env.BOT_TOKEN) });
    if (req.method !== 'POST' || url.pathname !== '/sync') return json({ ok: false, error: 'not_found' }, 404);
    if (!env.DB || !env.BOT_TOKEN) return json({ ok: false, error: 'not_configured' }, 500);
    let body;
    try { body = JSON.parse(await req.text()); } catch (e) { return json({ ok: false, error: 'bad_json' }, 400); }
    const v = await verify(String(body.initData || ''), env.BOT_TOKEN);
    if (!v) return json({ ok: false, error: 'bad_init_data' }, 401);
    let user = null;
    try { user = JSON.parse(v.get('user') || 'null'); } catch (e) {}
    if (!user || !user.id) return json({ ok: false, error: 'no_user' }, 400);
    const uid = String(user.id);
    let code = await env.DB.get('t:' + uid);
    let invitedBy = await env.DB.get('b:' + uid);
    let isNew = false;
    if (!code) {
      isNew = true;
      code = clean(body.code);
      if (code.length < 4 || (await env.DB.get('c:' + code))) code = genCode();
      await env.DB.put('t:' + uid, code);
      await env.DB.put('c:' + code, uid);
      const m = String(v.get('start_param') || '').match(/^ref_?([A-Za-z0-9]{3,16})$/);
      if (m) {
        const ref = m[1].toUpperCase();
        const owner = await env.DB.get('c:' + ref);
        if (owner && owner !== uid) {
          const n = String(user.first_name || user.username || 'Друг').slice(0, 32);
          await env.DB.put('r:' + ref + ':' + uid, '1', { metadata: { n, t: Date.now() } });
          await env.DB.put('b:' + uid, ref);
          invitedBy = ref;
        }
      }
    }
    const refs = [];
    let cursor;
    do {
      const l = await env.DB.list({ prefix: 'r:' + code + ':', cursor });
      l.keys.forEach((k) => refs.push({ n: (k.metadata && k.metadata.n) || 'Друг', t: (k.metadata && k.metadata.t) || 0 }));
      cursor = l.list_complete ? null : l.cursor;
    } while (cursor);
    refs.sort((a, b) => a.t - b.t);
    return json({ ok: true, code, invitedBy: invitedBy || null, isNew, refs });
  },
};
