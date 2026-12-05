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

function cookie(name, value, secure, maxAge) {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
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

async function readCol(name) {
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
function mutateCol(name, ids, fn) {
  return enqueue(name, async () => {
    let out;
    for (let attempt = 0; attempt < 3; attempt++) {
      const col = await readCol(name);
      out = await fn(col);
      await writeCol(name, col);
      if (!ids.length) return out;
      const check = await readCol(name);
      if (ids.every((id) => JSON.stringify(check[id]) === JSON.stringify(col[id]))) return out;
    }
    return out;
  });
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
  let sid = cookies[COOKIE_SID];
  if (!sid || !/^[A-Za-z0-9_-]{20,80}$/.test(sid)) {
    sid = randomId(24);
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

async function snapshot(sid, admin) {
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
    return { collections: out, admin: true };
  }

  const [pages, links, decisions, directives, settings] = await Promise.all(
    ['pages', 'links', 'decisions', 'directives', 'settings'].map(readCol)
  );
  const admitted = decisions[sid] && decisions[sid].status === 'admitted';
  const out = { pages: {}, links, decisions: {}, directives: {}, settings: { site: { defaultPage: '' } }, requests: {} };

  for (const [id, doc] of Object.entries(pages)) {
    out.pages[id] = doc.access !== 'open' && !admitted ? { ...doc, html: '' } : doc;
  }
  if (decisions[sid]) out.decisions[sid] = decisions[sid];
  if (directives[sid]) out.directives[sid] = directives[sid];
  if (settings.site) out.settings.site = { defaultPage: String(settings.site.defaultPage || '').slice(0, 100) };
  return { collections: out, admin: false };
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

    if (action === 'init') {
      return send(res, 200, { sid, admin, adminConfigured: !!(process.env.ACCESS_ADMIN_USERNAME && process.env.ACCESS_ADMIN_PASSWORD) });
    }

    if (action === 'snapshot') return send(res, 200, await snapshot(sid, admin));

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
        const col = await readCol(collection);
        return send(res, 200, { exists: !!col[id], data: col[id] || null });
      }
      if (collection === 'pages') {
        const [pages, decisions] = await Promise.all([readCol('pages'), readCol('decisions')]);
        const p = pages[id];
        if (p && (p.access === 'open' || (decisions[sid] && decisions[sid].status === 'admitted'))) return send(res, 200, { exists: true, data: p });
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

        const decs = await readCol('decisions');
        if (decs[sid] && decs[sid].status === 'denied') return send(res, 200, { ok: true, id });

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
