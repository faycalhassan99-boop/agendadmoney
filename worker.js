// Agenda D-Money : API + rappels Web Push (Cloudflare Workers + D1). Heure de référence : Africa/Djibouti (UTC+3)
const OFF = 3 * 3600 * 1000, enc = new TextEncoder();
const TYPES = ['Prospecter', 'Réactiver', 'Déployer', 'Réunion', 'Autres'], AVANT = [0, 15, 30, 60, 1440];
const SCHEMA = [
`CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, name TEXT NOT NULL, name_key TEXT NOT NULL UNIQUE, phone TEXT, salt TEXT NOT NULL, pin_hash TEXT NOT NULL, created_at INTEGER NOT NULL)`,
`CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at INTEGER NOT NULL)`,
`CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, endpoint TEXT NOT NULL UNIQUE, p256dh TEXT NOT NULL, auth TEXT NOT NULL, ua TEXT, created_at INTEGER NOT NULL)`,
`CREATE TABLE IF NOT EXISTS appointments (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, type TEXT NOT NULL, nom TEXT, soc TEXT, sujet TEXT, com TEXT, extra TEXT, start_ts INTEGER NOT NULL, avant INTEGER NOT NULL DEFAULT 0, cancelled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
`CREATE TABLE IF NOT EXISTS participants (appt_id TEXT NOT NULL, user_id TEXT NOT NULL, PRIMARY KEY (appt_id, user_id))`,
`CREATE TABLE IF NOT EXISTS reminders (id INTEGER PRIMARY KEY AUTOINCREMENT, appt_id TEXT NOT NULL, user_id TEXT NOT NULL, minutes_before INTEGER NOT NULL, fire_ts INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending', sent_at INTEGER, UNIQUE (appt_id, user_id, minutes_before))`,
`CREATE INDEX IF NOT EXISTS idx_rem_due ON reminders (status, fire_ts)`,
`CREATE TABLE IF NOT EXISTS reset_tokens (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at INTEGER NOT NULL)`,
`CREATE TABLE IF NOT EXISTS attempts (k TEXT PRIMARY KEY, n INTEGER NOT NULL, t INTEGER NOT NULL)`];

const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
const b64u = b => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64uToBytes = s => { s = s.trim().replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };
const hex = b => [...b].map(x => x.toString(16).padStart(2, '0')).join('');
const unhex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
const rid = () => hex(crypto.getRandomValues(new Uint8Array(16)));
const sha = async s => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(s))));
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
async function hashPin(pin, salt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveBits']);
  return hex(new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unhex(salt), iterations: 10000 }, k, 256)));
}
let schemaReady;
const ensureSchema = env => schemaReady || (schemaReady = env.DB.batch(SCHEMA.map(s => env.DB.prepare(s))).catch(e => { schemaReady = null; throw e; }));

// ---------- Web Push (VAPID + chiffrement RFC 8291) ----------
async function hmac(key, data) { const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); return new Uint8Array(await crypto.subtle.sign('HMAC', k, data)); }
async function encryptPayload(p256dh, auth, plain) {
  const ua = b64uToBytes(p256dh), au = b64uToBytes(auth);
  const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', ua, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, kp.privateKey, 256));
  const salt = crypto.getRandomValues(new Uint8Array(16)), one = new Uint8Array([1]);
  const ikm = (await hmac(await hmac(au, ecdh), concat(enc.encode('WebPush: info\0'), ua, asPub, one))).slice(0, 32);
  const prk = await hmac(salt, ikm);
  const cek = (await hmac(prk, concat(enc.encode('Content-Encoding: aes128gcm\0'), one))).slice(0, 16);
  const nonce = (await hmac(prk, concat(enc.encode('Content-Encoding: nonce\0'), one))).slice(0, 12);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, concat(plain, new Uint8Array([2]))));
  return concat(salt, new Uint8Array([0, 0, 16, 0, 65]), asPub, ct);
}
let vKey; const jwtCache = new Map();
async function vapidJwt(env, aud) {
  const c = jwtCache.get(aud); if (c && c.exp > Date.now() + 3600e3) return c.jwt;
  if (!vKey) { const p = b64uToBytes(env.VAPID_PUBLIC_KEY); vKey = crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: b64u(p.slice(1, 33)), y: b64u(p.slice(33, 65)), d: env.VAPID_PRIVATE_KEY.trim(), ext: true }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']); }
  const exp = Math.floor(Date.now() / 1000) + 12 * 3600;
  const head = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' }))), pay = b64u(enc.encode(JSON.stringify({ aud, exp, sub: env.VAPID_SUBJECT.trim() })));
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, await vKey, enc.encode(head + '.' + pay)));
  const jwt = head + '.' + pay + '.' + b64u(sig); jwtCache.set(aud, { jwt, exp: exp * 1000 }); return jwt;
}
async function sendPush(env, dev, msg) {
  const body = await encryptPayload(dev.p256dh, dev.auth, enc.encode(JSON.stringify(msg)));
  const jwt = await vapidJwt(env, new URL(dev.endpoint).origin);
  const r = await fetch(dev.endpoint, { method: 'POST', body, headers: { Authorization: `vapid t=${jwt}, k=${env.VAPID_PUBLIC_KEY.trim()}`, 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '3600', Urgency: 'high' } });
  if (r.status === 404 || r.status === 410) await env.DB.prepare('DELETE FROM devices WHERE id=?').bind(dev.id).run();
  return r.status;
}
const MOIS = ['janvier', 'février', 'mars', 'avril', 'mai', 'juin', 'juillet', 'août', 'septembre', 'octobre', 'novembre', 'décembre'];
function buildMessage(a, mn) {
  const d = new Date(a.start_ts + OFF), p2 = n => String(n).padStart(2, '0');
  const k = { 'Réunion': 'Rappel de réunion', 'Prospecter': 'Rappel de prospection', 'Réactiver': 'Rappel de réactivation', 'Déployer': 'Rappel de déploiement' }[a.type] || 'Rappel de rendez-vous';
  const who = [a.nom, a.soc ? '(' + a.soc + ')' : ''].filter(Boolean).join(' ');
  const L = [k + ' : ' + ([who, a.sujet].filter(Boolean).join(' – ') || a.type) + '.', `Date : ${d.getUTCDate()} ${MOIS[d.getUTCMonth()]} ${d.getUTCFullYear()}.`, `Heure : ${p2(d.getUTCHours())}h${p2(d.getUTCMinutes())}.`];
  if (mn > 0) L.push(mn === 1440 ? 'C’est demain.' : 'Dans ' + mn + ' minutes.');
  if (a.com) L.push('Note : ' + String(a.com).slice(0, 120));
  L.push(a.type === 'Réunion' ? 'Merci de vous préparer pour cette réunion.' : 'Merci de vous préparer pour ce rendez-vous.');
  return { title: 'AGENDA D-MONEY', body: L.join('\n'), tag: 'rdv-' + a.id + '-' + mn, url: '/' };
}
async function runReminders(env) {
  await ensureSchema(env);
  if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY || !env.VAPID_SUBJECT) return;
  const now = Date.now();
  await env.DB.batch([env.DB.prepare('DELETE FROM attempts WHERE t<?').bind(now - WIN), env.DB.prepare('DELETE FROM reset_tokens WHERE expires_at<?').bind(now)]);
  await env.DB.prepare("UPDATE reminders SET status='expired' WHERE status='pending' AND fire_ts < ?").bind(now - 30 * 60000).run();
  // On « réserve » les rappels avant l'envoi : c'est ce qui empêche les doublons.
  const due = (await env.DB.prepare("UPDATE reminders SET status='sent', sent_at=?1 WHERE id IN (SELECT id FROM reminders WHERE status='pending' AND fire_ts<=?1 ORDER BY fire_ts LIMIT 10) RETURNING appt_id, user_id, minutes_before").bind(now).all()).results || [];
  await Promise.all(due.map(async r => {
    try {
      const a = await env.DB.prepare('SELECT * FROM appointments WHERE id=? AND cancelled=0').bind(r.appt_id).first(); if (!a) return;
      const devs = (await env.DB.prepare('SELECT * FROM devices WHERE user_id=?').bind(r.user_id).all()).results || [];
      const msg = buildMessage(a, r.minutes_before);
      await Promise.all(devs.map(d => sendPush(env, d, msg).catch(e => console.error('push', e.message))));
    } catch (e) { console.error('reminder', e.message); }
  }));
}

// ---------- API ----------
const SPUSH = ['fcm.googleapis.com', 'push.apple.com', 'push.services.mozilla.com', 'notify.windows.com'];
async function getUser(req, env) {
  const t = (req.headers.get('Authorization') || '').replace(/^Bearer /, ''); if (!t) return null;
  return env.DB.prepare('SELECT u.id,u.name,u.phone FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.created_at>?').bind(await sha(t), Date.now() - 365 * 864e5).first();
}
async function newSession(env, uid) { const t = rid() + rid(); await env.DB.prepare('INSERT INTO sessions VALUES (?,?,?)').bind(await sha(t), uid, Date.now()).run(); return t; }
const WIN = 15 * 60000, num8 = v => String(v || '').replace(/\D/g, '').slice(-8);
const blocked = async (env, k, max) => { const r = await env.DB.prepare('SELECT n,t FROM attempts WHERE k=?').bind(k).first(); return !!r && r.t > Date.now() - WIN && r.n >= max; };
const bump = (env, k) => env.DB.prepare('INSERT INTO attempts (k,n,t) VALUES (?1,1,?2) ON CONFLICT(k) DO UPDATE SET n=CASE WHEN t<?2-?3 THEN 1 ELSE n+1 END, t=CASE WHEN t<?2-?3 THEN ?2 ELSE t END').bind(k, Date.now(), WIN).run();
const unbump = (env, k) => env.DB.prepare('DELETE FROM attempts WHERE k=?').bind(k).run();
const TROP = () => json({ error: 'Trop de tentatives. Réessayez dans 15 minutes.' }, 429);
const s = (v, n) => String(v == null ? '' : v).trim().slice(0, n);
function clean(b) {
  const ts = Number(b.ts), avant = Number(b.avant || 0);
  if (!TYPES.includes(b.type)) return { error: 'Type de rendez-vous invalide' };
  if (!Number.isFinite(ts)) return { error: 'Date ou heure invalide' };
  if (!AVANT.includes(avant)) return { error: 'Rappel invalide' };
  const inv = (Array.isArray(b.inv) ? b.inv : []).slice(0, 20).map(c => ({ id: s(c.id, 40), nom: s(c.nom, 60), tel: s(c.tel, 30), mail: s(c.mail, 80) }));
  return { type: b.type, nom: s(b.nom, 80), soc: s(b.soc, 80), sujet: s(b.sujet, 120), com: s(b.com, 300), ts, avant, extra: JSON.stringify(inv) };
}
async function uidsOf(env, ids, me) {
  const all = new Set(((await env.DB.prepare('SELECT id FROM users').all()).results || []).map(r => r.id));
  return [...new Set([me, ...(Array.isArray(ids) ? ids : []).filter(i => all.has(i))])];
}
const remStmts = (env, id, uids, ts, avant, now) => {
  const out = [];
  for (const u of uids) for (const mn of new Set([avant, 0])) { const f = ts - mn * 60000; if (f >= now - 60000) out.push(env.DB.prepare('INSERT OR IGNORE INTO reminders (appt_id,user_id,minutes_before,fire_ts) VALUES (?,?,?,?)').bind(id, u, mn, f)); }
  return out;
};
async function api(req, env, url) {
  const p = url.pathname.slice(4), m = req.method, B = (m === 'POST' || m === 'PUT') ? await req.json().catch(() => ({})) : {};
  if (p === '/status') return json({ db: !!env.DB, vapid: !!(env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY), subject: !!env.VAPID_SUBJECT, teamCode: !!env.TEAM_CODE });
  if (p === '/vapid-public') return env.VAPID_PUBLIC_KEY ? json({ key: env.VAPID_PUBLIC_KEY.trim() }) : json({ error: 'Clés VAPID non configurées sur le serveur' }, 500);
  if (p === '/register') {
    if (!env.TEAM_CODE) return json({ error: 'Code d’équipe non configuré sur le serveur' }, 500);
    if (s(B.teamCode, 100) !== String(env.TEAM_CODE).trim()) return json({ error: 'Code d’équipe incorrect' }, 403);
    const name = s(B.name, 40), pin = String(B.pin || '');
    if (name.length < 2 || pin.length < 6) return json({ error: 'Nom (2 lettres min.) et code personnel (6 caractères min.) obligatoires' }, 400);
    const id = rid(), salt = rid();
    try { await env.DB.prepare('INSERT INTO users VALUES (?,?,?,?,?,?,?)').bind(id, name, name.toLowerCase(), s(B.phone, 30), salt, await hashPin(pin, salt), Date.now()).run(); } catch (e) { return json({ error: 'Ce nom est déjà utilisé' }, 409); }
    return json({ token: await newSession(env, id) });
  }
  const ip = 'ip:' + (req.headers.get('CF-Connecting-IP') || 'x');
  if (p === '/login') {
    const nk = s(B.name, 40).toLowerCase(), k1 = 'login:' + nk;
    if (await blocked(env, k1, 5) || await blocked(env, ip, 30)) return TROP();
    const u = await env.DB.prepare('SELECT * FROM users WHERE name_key=?').bind(nk).first();
    if (!u || (await hashPin(String(B.pin || ''), u.salt)) !== u.pin_hash) { await bump(env, k1); await bump(env, ip); return json({ error: 'Nom ou code incorrect' }, 401); }
    await unbump(env, k1);
    return json({ token: await newSession(env, u.id) });
  }
  if (p === '/reset/verify') {   // étape 1 : le serveur vérifie nom + téléphone + code d'équipe
    const nk = s(B.name, 40).toLowerCase(), k1 = 'reset:' + nk, k2 = 'r' + ip;
    if (await blocked(env, k1, 5) || await blocked(env, k2, 20)) return TROP();
    const u = await env.DB.prepare('SELECT * FROM users WHERE name_key=?').bind(nk).first(), ph = num8(B.phone);
    const ok = !!u && ph.length >= 8 && num8(u.phone) === ph && !!env.TEAM_CODE && s(B.teamCode, 100) === String(env.TEAM_CODE).trim();
    if (!ok) { await bump(env, k1); await bump(env, k2); return json({ error: 'Informations incorrectes' }, 403); }
    const t = rid() + rid();
    await env.DB.batch([env.DB.prepare('DELETE FROM reset_tokens WHERE user_id=?').bind(u.id), env.DB.prepare('INSERT INTO reset_tokens VALUES (?,?,?)').bind(await sha(t), u.id, Date.now() + 10 * 60000), env.DB.prepare('DELETE FROM attempts WHERE k=?').bind(k1)]);
    return json({ resetToken: t });
  }
  if (p === '/reset/confirm') {  // étape 2 : nouveau code, enregistré avec le même hachage que l'inscription
    if (await blocked(env, 'r' + ip, 20)) return TROP();
    const pin = String(B.newPin || ''); if (pin.length < 6) return json({ error: 'Code personnel : 6 caractères minimum' }, 400);
    const th = await sha(s(B.resetToken, 200)), row = await env.DB.prepare('SELECT user_id FROM reset_tokens WHERE token_hash=? AND expires_at>?').bind(th, Date.now()).first();
    if (!row) { await bump(env, 'r' + ip); return json({ error: 'Demande expirée, recommencez' }, 403); }
    const salt = rid();
    await env.DB.batch([env.DB.prepare('UPDATE users SET salt=?,pin_hash=? WHERE id=?').bind(salt, await hashPin(pin, salt), row.user_id), env.DB.prepare('DELETE FROM reset_tokens WHERE user_id=?').bind(row.user_id), env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(row.user_id)]);
    return json({ ok: true });
  }
  const me = await getUser(req, env); if (!me) return json({ error: 'Session expirée, reconnectez-vous' }, 401);
  if (p === '/me') return json({ id: me.id, name: me.name });
  if (p === '/users') return json((await env.DB.prepare('SELECT u.id,u.name,(SELECT COUNT(*) FROM devices d WHERE d.user_id=u.id) AS push FROM users u ORDER BY u.name').all()).results);
  if (p === '/push/subscribe') {
    const sub = B.subscription || {}, k = sub.keys || {};
    let host = ''; try { host = new URL(sub.endpoint).hostname; } catch (e) {}
    if (!k.p256dh || !k.auth || !SPUSH.some(h => host === h || host.endsWith('.' + h))) return json({ error: 'Abonnement push invalide' }, 400);
    await env.DB.prepare('INSERT INTO devices (id,user_id,endpoint,p256dh,auth,ua,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(endpoint) DO UPDATE SET user_id=?2,p256dh=?4,auth=?5,ua=?6').bind(rid(), me.id, sub.endpoint, k.p256dh, k.auth, s(req.headers.get('User-Agent'), 200), Date.now()).run();
    return json({ ok: true });
  }
  if (p === '/push/unsubscribe') { await env.DB.prepare('DELETE FROM devices WHERE endpoint=? AND user_id=?').bind(s(B.endpoint, 1000), me.id).run(); return json({ ok: true }); }
  if (p === '/push/test') {
    if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY || !env.VAPID_SUBJECT) return json({ error: 'Clés VAPID non configurées' }, 500);
    const devs = (await env.DB.prepare('SELECT * FROM devices WHERE user_id=?').bind(me.id).all()).results || [];
    const st = await Promise.all(devs.map(d => sendPush(env, d, { title: 'AGENDA D-MONEY', body: 'Test réussi : les notifications fonctionnent sur cet appareil.', tag: 'test', url: '/' }).catch(e => 'erreur ' + e.message)));
    return json({ devices: devs.length, statuses: st });
  }
  if (p === '/appointments' && m === 'GET') {
    const W = 'a.cancelled=0 AND (a.owner_id=?1 OR a.id IN (SELECT appt_id FROM participants WHERE user_id=?1))';
    const rows = (await env.DB.prepare(`SELECT a.*,u.name AS owner_name FROM appointments a JOIN users u ON u.id=a.owner_id WHERE ${W} ORDER BY a.start_ts`).bind(me.id).all()).results || [];
    const ps = (await env.DB.prepare(`SELECT p.appt_id,u.id,u.name FROM participants p JOIN users u ON u.id=p.user_id WHERE p.appt_id IN (SELECT a.id FROM appointments a WHERE ${W})`).bind(me.id).all()).results || [];
    return json(rows.map(a => ({ id: a.id, mine: a.owner_id === me.id, owner: a.owner_name, type: a.type, nom: a.nom, soc: a.soc, sujet: a.sujet, com: a.com, ts: a.start_ts, avant: a.avant, participants: ps.filter(x => x.appt_id === a.id).map(x => ({ id: x.id, name: x.name })), inv: a.owner_id === me.id ? JSON.parse(a.extra || '[]') : [] })));
  }
  if (p === '/appointments' && m === 'POST') {
    const a = clean(B); if (a.error) return json({ error: a.error }, 400);
    const id = rid(), now = Date.now(), uids = await uidsOf(env, B.participantIds, me.id);
    await env.DB.batch([env.DB.prepare('INSERT INTO appointments (id,owner_id,type,nom,soc,sujet,com,extra,start_ts,avant,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)').bind(id, me.id, a.type, a.nom, a.soc, a.sujet, a.com, a.extra, a.ts, a.avant, now, now), ...uids.map(u => env.DB.prepare('INSERT INTO participants VALUES (?,?)').bind(id, u)), ...remStmts(env, id, uids, a.ts, a.avant, now)]);
    return json({ id });
  }
  const mm = p.match(/^\/appointments\/([0-9a-f]+)$/);
  if (mm) {
    const id = mm[1], cur = await env.DB.prepare('SELECT * FROM appointments WHERE id=? AND cancelled=0').bind(id).first();
    if (!cur) return json({ error: 'Rendez-vous introuvable' }, 404);
    if (cur.owner_id !== me.id) return json({ error: 'Seul le créateur peut modifier ou supprimer ce rendez-vous' }, 403);
    if (m === 'DELETE') { await env.DB.batch([env.DB.prepare('UPDATE appointments SET cancelled=1, updated_at=? WHERE id=?').bind(Date.now(), id), env.DB.prepare('DELETE FROM reminders WHERE appt_id=?').bind(id)]); return json({ ok: true }); }
    if (m === 'PUT') {
      const a = clean(B); if (a.error) return json({ error: a.error }, 400);
      const now = Date.now(), uids = await uidsOf(env, B.participantIds, me.id), changed = a.ts !== cur.start_ts || a.avant !== cur.avant;
      await env.DB.batch([env.DB.prepare('UPDATE appointments SET type=?,nom=?,soc=?,sujet=?,com=?,extra=?,start_ts=?,avant=?,updated_at=? WHERE id=?').bind(a.type, a.nom, a.soc, a.sujet, a.com, a.extra, a.ts, a.avant, now, id), env.DB.prepare('DELETE FROM participants WHERE appt_id=?').bind(id), ...uids.map(u => env.DB.prepare('INSERT INTO participants VALUES (?,?)').bind(id, u)),
        changed ? env.DB.prepare('DELETE FROM reminders WHERE appt_id=?').bind(id) : env.DB.prepare('DELETE FROM reminders WHERE appt_id=?1 AND user_id NOT IN (SELECT user_id FROM participants WHERE appt_id=?1)').bind(id), ...remStmts(env, id, uids, a.ts, a.avant, now)]);
      return json({ ok: true });
    }
  }
  return json({ error: 'Introuvable' }, 404);
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
    try { if (!env.DB) return json({ error: 'Base de données D1 non liée (binding DB)' }, 500); await ensureSchema(env); return await api(req, env, url); }
    catch (e) { console.error(e); return json({ error: 'Erreur serveur : ' + e.message }, 500); }
  },
  async scheduled(ev, env, ctx) { ctx.waitUntil(runReminders(env)); }
};
