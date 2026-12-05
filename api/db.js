import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { get, put } from '@vercel/blob';

/*
  Storage layout (fixes lost updates):
  - Each collection lives in its OWN blob: access-app/v2/<collection>.json
    so a visitor heartbeat can no longer overwrite an admin decision / setting.
  - Writes are serialised per collection and verified by reading back.
  - Admin sessions are signed cookies (no storage, can't be lost).
  - Your old single blob (access-app/state.json) is read once as a fallback,
    so existing pages/links/workflows are migrated automatically.
*/

/*
  DATABASE: if an Upstash Redis integration is connected to the Vercel project
  (env KV_REST_API_URL + KV_REST_API_TOKEN, or UPSTASH_REDIS_REST_URL/_TOKEN) the app
  stores everything in Redis: instant, strongly consistent, no read-modify-write races.
  Your existing Blob data is copied into Redis automatically, once.
  Without Redis it falls back to Vercel Blob (slower, can serve stale data).
*/
const REDIS_URL = (process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || '').replace(/\/$/, '');
const REDIS_TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || '';
const useRedis = !!(REDIS_URL && REDIS_TOKEN);
const rkey = (n) => `access:${n}`;
const LEGACY_PATH = 'access-app/state.json';
const shardPath = (n) => `access-app/v2/${n}.json`;
const COLLECTIONS = new Set(['requests','decisions','directives','pages','links','workflows','events','profiles','settings']);
const COOKIE_SID = 'access_sid';
const COOKIE_ADMIN = 'access_admin';
const MAX_BODY = 260000;
const MAX_BATCH = 200;
const EVENT_MAX_AGE = 48 * 3600 * 1000;
const EVENT_CAP = 2000;
const EVENT_KEEP = 1600;
const ADMIN_EVENTS_IN_SNAPSHOT = 1500;

function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) {
      try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch {}
    }
  }
  return out;
}

// SameSite=None; Secure; Partitioned lets the cookie work when this site is embedded
// in an iframe (e.g. Google Sites). Plain http (local dev) falls back to Lax.
function cookie(name, value, secure, maxAge) {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Max-Age=${maxAge}${secure ? '; SameSite=None; Secure; Partitioned' : '; SameSite=Lax'}`;
}

function send(res, status, data, extra = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...extra });
  res.end(JSON.stringify(data));
}

/* ---------------- storage ---------------- */

let legacyCache; // undefined = not loaded yet (never cache failures)

async function getLegacy() {
  if (legacyCache !== undefined) return legacyCache;
  const blob = await get(LEGACY_PATH, { access: 'private', useCache: false });
  legacyCache = blob ? JSON.parse(await new Response(blob.stream).text()) : null;
  return legacyCache;
}

async function readBlobShard(name) {
  if (!process.env.BLOB_STORE_ID && !process.env.BLOB_READ_WRITE_TOKEN) throw new Error('Connect a Private Vercel Blob store to this project first.');
  const blob = await get(shardPath(name), { access: 'private', useCache: false });
  if (blob) return JSON.parse(await new Response(blob.stream).text());
  const legacy = await getLegacy();
  const old = legacy && legacy.collections && legacy.collections[name];
  return old ? { ...old } : {};
}

async function blobReadCol(name) {
  if (!process.env.VERCEL) {
    try { return JSON.parse(await fs.readFile(path.join('/tmp', `access-vercel-${name}.json`), 'utf8')); }
    catch { return {}; }
  }
  if (!process.env.BLOB_STORE_ID && !process.env.BLOB_READ_WRITE_TOKEN) throw new Error('Connect a Private Vercel Blob store to this project first.');

  const blob = await get(shardPath(name), { access: 'private', useCache: false });
  if (blob) return JSON.parse(await new Response(blob.stream).text());

  // shard doesn't exist yet -> seed from the old single-file state
  const legacy = await getLegacy();
  const old = legacy && legacy.collections && legacy.collections[name];
  return old ? { ...old } : {};
}

async function writeCol(name, col) {
  if (!process.env.VERCEL) {
    await fs.writeFile(path.join('/tmp', `access-vercel-${name}.json`), JSON.stringify(col), 'utf8');
    return;
  }
  await put(shardPath(name), JSON.stringify(col), { access: 'private', addRandomSuffix: false, allowOverwrite: true, contentType: 'application/json', cacheControlMaxAge: 1 });
}

const queues = new Map();
function enqueue(key, fn) {
  const prev = queues.get(key) || Promise.resolve();
  const task = prev.then(fn);
  queues.set(key, task.catch(() => {}));
  return task;
}

// Read-modify-write one collection. `ids` = documents we touched; after writing we
// read back and retry if another instance overwrote them (cheap insurance).
function blobMutate(name, ids, fn) {
  return enqueue(name, async () => {
    let out;
    for (let attempt = 0; attempt < 3; attempt++) {
      const col = await blobReadCol(name);
      out = await fn(col);
      await writeCol(name, col);
      if (!ids.length) return out;
      const check = await blobReadCol(name);
      if (ids.every((id) => JSON.stringify(check[id]) === JSON.stringify(col[id]))) return out;
    }
    return out;
  });
}

/* ---------------- redis ---------------- */

async function redis(cmds) {
  const r = await fetch(REDIS_URL + '/pipeline', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + REDIS_TOKEN, 'Content-Type': 'application/json' },
    body: JSON.stringify(cmds)
  });
  const j = await r.json().catch(() => null);
  if (!r.ok || !Array.isArray(j)) throw new Error((j && j.error) || ('Database error ' + r.status));
  return j.map((x) => { if (x && x.error) throw new Error(x.error); return x.result; });
}

function pairsToObj(flat) {
  const out = {};
  if (Array.isArray(flat)) {
    for (let i = 0; i + 1 < flat.length; i += 2) { try { out[flat[i]] = JSON.parse(flat[i + 1]); } catch {} }
  } else if (flat && typeof flat === 'object') {
    for (const [k, v] of Object.entries(flat)) { try { out[k] = JSON.parse(v); } catch {} }
  }
  return out;
}

let migrating = null;
function ensureMigrated() {
  if (!useRedis) return Promise.resolve();
  if (migrating) return migrating;
  migrating = (async () => {
    const [done] = await redis([['GET', 'access:migrated']]);
    if (done) return;
    const blobOk = !!process.env.VERCEL && !!(process.env.BLOB_STORE_ID || process.env.BLOB_READ_WRITE_TOKEN);
    if (blobOk) {
      const [lock] = await redis([['SET', 'access:migrate-lock', '1', 'NX', 'EX', '120']]);
      if (lock !== 'OK') return; // another instance is migrating
      const cmds = [];
      for (const name of ['pages', 'links', 'workflows', 'decisions', 'directives', 'settings', 'profiles']) {
        const col = await readBlobShard(name);
        for (const [id, doc] of Object.entries(col)) cmds.push(['HSETNX', rkey(name), id, JSON.stringify(doc)]);
      }
      for (let i = 0; i < cmds.length; i += 200) await redis(cmds.slice(i, i + 200));
    }
    await redis([['SET', 'access:migrated', '1'], ['INCR', 'access:ver'], ['INCR', 'access:aver']]);
  })().catch((e) => { migrating = null; throw e; });
  return migrating;
}

async function redisReadCol(name) {
  const [flat] = await redis([['HGETALL', rkey(name)]]);
  return pairsToObj(flat);
}

async function redisMutate(name, ids, fn) {
  const key = rkey(name);
  const col = {};
  const uniq = [...new Set(ids)];
  if (uniq.length) {
    const [vals] = await redis([['HMGET', key, ...uniq]]);
    uniq.forEach((id, i) => { if (vals[i] != null) { try { col[id] = JSON.parse(vals[i]); } catch {} } });
  }
  const before = {};
  for (const k of Object.keys(col)) before[k] = JSON.stringify(col[k]);

  const out = await fn(col);

  const cmds = [], setArgs = [];
  for (const k of Object.keys(col)) { const j = JSON.stringify(col[k]); if (before[k] !== j) setArgs.push(k, j); }
  if (setArgs.length) cmds.push(['HSET', key, ...setArgs]);
  const del = Object.keys(before).filter((k) => !(k in col));
  if (del.length) cmds.push(['HDEL', key, ...del]);
  if (cmds.length) {
    cmds.push(['INCR', 'access:aver']);
    if (name !== 'events' && name !== 'requests') cmds.push(['INCR', 'access:ver']);
    await redis(cmds);
  }
  if (name === 'events' && Math.random() < 0.03) await trimEventsRedis();
  return out;
}

async function trimEventsRedis() {
  const col = await redisReadCol('events');
  const keys = Object.keys(col);
  const cutoff = Date.now() - EVENT_MAX_AGE;
  const drop = new Set(keys.filter((k) => (col[k].t || 0) < cutoff));
  const rest = keys.filter((k) => !drop.has(k));
  if (rest.length > EVENT_CAP) {
    rest.sort((a, b) => (col[a].t || 0) - (col[b].t || 0));
    rest.slice(0, rest.length - EVENT_KEEP).forEach((k) => drop.add(k));
  }
  const arr = [...drop];
  for (let i = 0; i < arr.length; i += 200) await redis([['HDEL', rkey('events'), ...arr.slice(i, i + 200)]]);
}

/* ---- storage dispatch ---- */
const readCol = (name) => (useRedis ? redisReadCol(name) : blobReadCol(name));
const mutateCol = (name, ids, fn) => (useRedis ? redisMutate(name, ids, fn) : blobMutate(name, ids, fn));
async function readDoc(name, id) {
  if (useRedis) { const [v] = await redis([['HGET', rkey(name), id]]); try { return v ? JSON.parse(v) : undefined; } catch { return undefined; } }
  return (await blobReadCol(name))[id];
}

/* ---------------- auth ---------------- */

function randomId(bytes = 24) { return crypto.randomBytes(bytes).toString('base64url'); }

function sessionKey() {
  return crypto.createHash('sha256')
    .update('access-admin-session|' + (process.env.ACCESS_ADMIN_USERNAME || '') + '|' + (process.env.ACCESS_ADMIN_PASSWORD || ''))
    .digest();
}

function signToken(exp) {
  const body = exp + '.' + randomId(12);
  const sig = crypto.createHmac('sha256', sessionKey()).update(body).digest('base64url');
  return body + '.' + sig;
}

function secureEqual(a, b) {
  const ah = crypto.createHash('sha256').update(String(a)).digest();
  const bh = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ah, bh);
}

function isAdmin(token) {
  if (!token || !process.env.ACCESS_ADMIN_USERNAME || !process.env.ACCESS_ADMIN_PASSWORD) return false;
  const parts = String(token).split('.');
  if (parts.length !== 3) return false;
  const expected = crypto.createHmac('sha256', sessionKey()).update(parts[0] + '.' + parts[1]).digest('base64url');
  return secureEqual(parts[2], expected) && Number(parts[0]) > Date.now();
}

function ownSession(req, res) {
  const cookies = parseCookies(req.headers.cookie || '');
  const okSid = (x) => typeof x === 'string' && /^[A-Za-z0-9_-]{20,80}$/.test(x);
  let sid = cookies[COOKIE_SID];
  if (!okSid(sid)) {
    const hdr = String(req.headers['x-access-sid'] || '');
    sid = okSid(hdr) ? hdr : randomId(24);
    res.setHeader('Set-Cookie', [cookie(COOKIE_SID, sid, !!process.env.VERCEL, 31536000)]);
  }
  return { sid, adminToken: cookies[COOKIE_ADMIN] || '' };
}

/* ---------------- helpers ---------------- */

const allowedCollection = (n) => COLLECTIONS.has(n);

function splitPath(p) {
  const s = String(p || '').split('/');
  if (s.length !== 2 || !allowedCollection(s[0]) || !s[1] || s[1].length > 180) throw new Error('Invalid document path.');
  return s;
}

async function snapshot(sid, admin, clientVer) {
  let ver;
  if (useRedis) {
    const [v] = await redis([['GET', admin ? 'access:aver' : 'access:ver']]);
    ver = String(v || '0');
    if (clientVer !== undefined && clientVer !== null && String(clientVer) === ver) return { unchanged: true, ver };
  }

  if (admin) {
    const names = [...COLLECTIONS];
    const cols = await Promise.all(names.map(readCol));
    const out = {};
    names.forEach((n, i) => { out[n] = cols[i]; });
    const ek = Object.keys(out.events);
    if (ek.length > ADMIN_EVENTS_IN_SNAPSHOT) {
      ek.sort((a, b) => (out.events[b].t || 0) - (out.events[a].t || 0));
      const trimmed = {};
      for (const k of ek.slice(0, ADMIN_EVENTS_IN_SNAPSHOT)) trimmed[k] = out.events[k];
      out.events = trimmed;
    }
    return { collections: out, admin: true, ver };
  }

  const [pages, links, myDecision, myDirective, site] = await Promise.all([
    readCol('pages'), readCol('links'), readDoc('decisions', sid), readDoc('directives', sid), readDoc('settings', 'site')
  ]);
  const admitted = myDecision && myDecision.status === 'admitted';
  const out = { pages: {}, links, decisions: {}, directives: {}, settings: { site: { defaultPage: '' } }, requests: {} };

  for (const [id, doc] of Object.entries(pages)) {
    out.pages[id] = doc.access !== 'open' && !admitted ? { ...doc, html: '' } : doc;
  }
  if (myDecision) out.decisions[sid] = myDecision;
  if (myDirective) out.directives[sid] = myDirective;
  if (site) out.settings.site = { defaultPage: String(site.defaultPage || '').slice(0, 100) };
  return { collections: out, admin: false, ver };
}

async function readBody(req) {
  let body = '';
  for await (const chunk of req) {
    body += chunk;
    if (body.length > MAX_BODY) throw new Error('Request is too large.');
  }
  return body ? JSON.parse(body) : {};
}

function sameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try { return new URL(origin).host === req.headers.host; } catch { return false; }
}

function applyOp(col, o, tolerant) {
  if (o.action === 'delete') delete col[o.id];
  else if (o.action === 'update') {
    if (!col[o.id]) { if (tolerant) return; throw new Error('Document does not exist.'); }
    col[o.id] = { ...col[o.id], ...(o.data || {}) };
  } else col[o.id] = o.data || {};
}

/* ---------------- handler ---------------- */

export default async function handler(req, res) {
  if (req.method !== 'POST') return send(res, 405, { error: 'Use POST.' }, { Allow: 'POST' });
  if (!sameOrigin(req)) return send(res, 403, { error: 'Cross-origin request blocked.' });

  let body;
  try { body = await readBody(req); }
  catch (e) { return send(res, 400, { error: e.message || 'Invalid JSON.' }); }

  const { sid, adminToken } = ownSession(req, res);

  try {
    const admin = isAdmin(adminToken);
    const action = body.action;
    const secure = !!process.env.VERCEL;
    if (useRedis && !['init', 'adminLogin', 'logout', 'adminSetup'].includes(action)) await ensureMigrated();

    if (action === 'init') {
      return send(res, 200, { sid, admin, adminConfigured: !!(process.env.ACCESS_ADMIN_USERNAME && process.env.ACCESS_ADMIN_PASSWORD) });
    }

    if (action === 'snapshot') return send(res, 200, await snapshot(sid, admin, body.ver));

    if (action === 'adminSetup') {
      return send(res, 410, { error: 'Admin setup is disabled. Configure ACCESS_ADMIN_USERNAME and ACCESS_ADMIN_PASSWORD in Vercel Environment Variables.' });
    }

    if (action === 'adminLogin') {
      const u = process.env.ACCESS_ADMIN_USERNAME || '';
      const p = process.env.ACCESS_ADMIN_PASSWORD || '';
      if (!u || !p) {
        return send(res, 503, { error: 'Admin login is not configured. Add ACCESS_ADMIN_USERNAME and ACCESS_ADMIN_PASSWORD in Vercel Project Settings → Environment Variables, then redeploy.' });
      }
      const user = String(body.username || '').trim();
      const password = String(body.password || '');
      if (!secureEqual(user, u) || !secureEqual(password, p)) return send(res, 401, { error: 'Incorrect username or password.' });

      const token = signToken(Date.now() + 7 * 24 * 60 * 60 * 1000);
      res.setHeader('Set-Cookie', [cookie(COOKIE_SID, sid, secure, 31536000), cookie(COOKIE_ADMIN, token, secure, 7 * 24 * 60 * 60)]);
      return send(res, 200, { ok: true, admin: true });
    }

    if (action === 'logout') {
      res.setHeader('Set-Cookie', [cookie(COOKIE_SID, sid, secure, 31536000), cookie(COOKIE_ADMIN, '', secure, 0)]);
      return send(res, 200, { ok: true });
    }

    if (action === 'get') {
      const [collection, id] = splitPath(body.path);
      const allowedSelf = (collection === 'decisions' || collection === 'directives' || collection === 'requests') && id === sid;

      if (admin || allowedSelf) {
        const d = await readDoc(collection, id);
        return send(res, 200, { exists: !!d, data: d || null });
      }
      if (collection === 'pages') {
        const [p, dec] = await Promise.all([readDoc('pages', id), readDoc('decisions', sid)]);
        if (p && (p.access === 'open' || (dec && dec.status === 'admitted'))) return send(res, 200, { exists: true, data: p });
      }
      return send(res, 403, { error: 'Not allowed.' });
    }

    if (action === 'batch') {
      if (!admin) return send(res, 403, { error: 'Admin access required.' });
      const ops = Array.isArray(body.ops) ? body.ops.slice(0, MAX_BATCH) : [];
      const byCol = {};
      for (const o of ops) {
        if (!o || !allowedCollection(o.collection) || !o.id || String(o.id).length > 180 || !['set', 'update', 'delete'].includes(o.action)) {
          return send(res, 400, { error: 'Invalid batch operation.' });
        }
        (byCol[o.collection] || (byCol[o.collection] = [])).push({ action: o.action, id: String(o.id), data: o.data });
      }
      await Promise.all(Object.entries(byCol).map(([c, list]) =>
        mutateCol(c, list.map((o) => o.id), (col) => { for (const o of list) applyOp(col, o, true); })
      ));
      return send(res, 200, { ok: true });
    }

    if (action === 'set' || action === 'update' || action === 'delete' || action === 'add') {
      const collection = body.collection;
      if (!allowedCollection(collection)) return send(res, 400, { error: 'Invalid collection.' });

      let id = body.id;
      if (action === 'add') id = randomId(12);
      if (!id || String(id).length > 180) return send(res, 400, { error: 'Invalid document ID.' });
      id = String(id);

      const publicRequest = collection === 'requests' && id === sid && (action === 'set' || action === 'update');
      const publicEvent = collection === 'events' && action === 'add';

      if (!admin && !publicRequest && !publicEvent) return send(res, 403, { error: 'Admin access required.' });

      if (publicRequest) {
        const v = body.data || {};
        const clean = { seen: Number(v.seen) || Date.now() };
        if (v.page !== undefined) clean.page = String(v.page || '').slice(0, 100);
        if (v.type !== undefined) clean.type = String(v.type || '').slice(0, 30);
        if (v.browser !== undefined) clean.browser = String(v.browser || '').slice(0, 40);
        if (v.tz !== undefined) clean.tz = String(v.tz || '').slice(0, 100);

        const myDec = await readDoc('decisions', sid);
        if (myDec && myDec.status === 'denied') return send(res, 200, { ok: true, id });

        await mutateCol('requests', [sid], (col) => {
          const prev = col[sid] || {};
          const next = { ...clean, at: Number(v.at) || prev.at || Date.now() };
          col[sid] = action === 'update' ? { ...prev, ...next } : { ...next };
        });
      } else if (publicEvent) {
        const v = body.data || {};
        const clean = {
          t: Number(v.t) || Date.now(),
          type: String(v.type || '').slice(0, 40),
          sid,
          ...Object.fromEntries(Object.entries(v).filter(([k]) => !['sid', 't', 'type'].includes(k)).slice(0, 12))
        };
        await mutateCol('events', [], (col) => {
          col[id] = clean;
          const cutoff = Date.now() - EVENT_MAX_AGE;
          for (const k of Object.keys(col)) if ((col[k].t || 0) < cutoff) delete col[k];
          const keys = Object.keys(col);
          if (keys.length > EVENT_CAP) {
            keys.sort((a, b) => (col[a].t || 0) - (col[b].t || 0));
            for (const k of keys.slice(0, keys.length - EVENT_KEEP)) delete col[k];
          }
        });
      } else {
        await mutateCol(collection, [id], (col) => applyOp(col, { action, id, data: body.data }, false));
      }

      return send(res, 200, { ok: true, id });
    }

    if (action === 'profiles') return send(res, 200, { profiles: {} });

    return send(res, 400, { error: 'Unknown action.' });
  } catch (e) {
    console.error('Access API error:', e);
    return send(res, 500, { error: e.message || 'Server error.' });
  }
}
