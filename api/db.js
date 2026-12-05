import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { get, put } from '@vercel/blob';

const STORE_PATH = 'access-app/state.json';
const COLLECTIONS = new Set([
  'requests', 'decisions', 'directives', 'pages',
  'links', 'workflows', 'events', 'profiles'
]);

const COOKIE_SID = 'access_sid';
const COOKIE_ADMIN = 'access_admin';
const MAX_BODY = 260000;

function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) {
      out[part.slice(0, i).trim()] =
        decodeURIComponent(part.slice(i + 1).trim());
    }
  }
  return out;
}

function cookie(name, value, secure, maxAge) {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
}

function send(res, status, data, extra = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extra
  });
  res.end(JSON.stringify(data));
}

function freshState() {
  return {
    collections: {
      requests: {},
      decisions: {},
      directives: {},
      pages: {},
      links: {},
      workflows: {},
      events: {},
      profiles: {}
    },
    admin: null,
    adminSessions: {},
    version: 1
  };
}

let localQueue = Promise.resolve();

async function readState() {
  if (!process.env.VERCEL) {
    const file = path.join('/tmp', 'access-vercel-state.json');

    try {
      return JSON.parse(await fs.readFile(file, 'utf8'));
    } catch {
      return freshState();
    }
  }

  if (!process.env.BLOB_STORE_ID && !process.env.BLOB_READ_WRITE_TOKEN) {
    throw new Error(
      'Connect a Private Vercel Blob store to this project first.'
    );
  }

  const blob = await get(STORE_PATH, {
    access: 'private',
    useCache: false
  });

  if (!blob) return freshState();

  const raw = await new Response(blob.stream).text();
  return JSON.parse(raw);
}

async function writeState(state) {
  state.version = (state.version || 0) + 1;

  if (!process.env.VERCEL) {
    const file = path.join('/tmp', 'access-vercel-state.json');
    await fs.writeFile(file, JSON.stringify(state), 'utf8');
    return;
  }

  await put(STORE_PATH, JSON.stringify(state), {
    access: 'private',
    addRandomSuffix: false,
    allowOverwrite: true,
    contentType: 'application/json',
    cacheControlMaxAge: 1
  });
}

async function mutate(fn) {
  const run = async () => {
    const state = await readState();
    const value = await fn(state);
    await writeState(state);
    return value;
  };

  const task = localQueue.then(run, run);
  localQueue = task.catch(() => {});
  return task;
}

function randomId(bytes = 24) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function ownSession(req, res) {
  const cookies = parseCookies(req.headers.cookie || '');
  let sid = cookies[COOKIE_SID];

  if (!sid || !/^[A-Za-z0-9_-]{20,80}$/.test(sid)) {
    sid = randomId(24);

    res.setHeader('Set-Cookie', [
      cookie(COOKIE_SID, sid, !!process.env.VERCEL, 31536000)
    ]);
  }

  return {
    sid,
    adminToken: cookies[COOKIE_ADMIN] || ''
  };
}

function isAdmin(state, token) {
  if (!token) return false;

  const expiry = state.adminSessions?.[token];
  return Number(expiry) > Date.now();
}

function secureEqual(a, b) {
  const hashA = crypto.createHash('sha256')
    .update(String(a))
    .digest();

  const hashB = crypto.createHash('sha256')
    .update(String(b))
    .digest();

  return crypto.timingSafeEqual(hashA, hashB);
}

function allowedCollection(name) {
  return COLLECTIONS.has(name);
}

function splitPath(p) {
  const parts = String(p || '').split('/');

  if (
    parts.length !== 2 ||
    !allowedCollection(parts[0]) ||
    !parts[1] ||
    parts[1].length > 180
  ) {
    throw new Error('Invalid document path.');
  }

  return parts;
}

function admitted(state, sid) {
  return state.collections.decisions?.[sid]?.status === 'admitted';
}

function publicSnapshot(state, sid, admin) {
  const source = state.collections || {};

  if (admin) {
    return {
      collections: source,
      admin: true
    };
  }

  const admittedUser = admitted(state, sid);
  const out = {};

  for (const name of ['pages', 'links']) {
    out[name] = {};

    for (const [id, doc] of Object.entries(source[name] || {})) {
      if (
        name === 'pages' &&
        doc.access !== 'open' &&
        !admittedUser
      ) {
        out[name][id] = { ...doc, html: '' };
      } else {
        out[name][id] = doc;
      }
    }
  }

  for (const name of ['decisions', 'directives']) {
    const doc = source[name]?.[sid];
    out[name] = doc ? { [sid]: doc } : {};
  }

  out.requests = {};

  if (source.requests?.[sid]) {
    out.requests[sid] = {
      [sid]: source.requests[sid]
    };
  }

  return {
    collections: out,
    admin: false
  };
}

async function readBody(req) {
  let body = '';

  for await (const chunk of req) {
    body += chunk;

    if (body.length > MAX_BODY) {
      throw new Error('Request is too large.');
    }
  }

  return body ? JSON.parse(body) : {};
}

function sameOrigin(req) {
  const origin = req.headers.origin;

  if (!origin) return true;

  const host = req.headers.host;

  try {
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return send(
      res,
      405,
      { error: 'Use POST.' },
      { Allow: 'POST' }
    );
  }

  if (!sameOrigin(req)) {
    return send(res, 403, {
      error: 'Cross-origin request blocked.'
    });
  }

  let body;

  try {
    body = await readBody(req);
  } catch (e) {
    return send(res, 400, {
      error: e.message || 'Invalid JSON.'
    });
  }

  const { sid, adminToken } = ownSession(req, res);

  try {
    const state = await readState();
    const admin = isAdmin(state, adminToken);
    const action = body.action;

    if (action === 'init') {
      return send(res, 200, {
        sid,
        admin,
        adminConfigured: !!(
          process.env.ACCESS_ADMIN_USERNAME &&
          process.env.ACCESS_ADMIN_PASSWORD
        )
      });
    }

    if (action === 'snapshot') {
      return send(res, 200, publicSnapshot(state, sid, admin));
    }

    if (action === 'adminSetup') {
      return send(res, 410, {
        error:
          'Admin setup is disabled. Configure ACCESS_ADMIN_USERNAME and ACCESS_ADMIN_PASSWORD in Vercel Environment Variables.'
      });
    }

    if (action === 'adminLogin') {
      const configuredUser =
        process.env.ACCESS_ADMIN_USERNAME || '';

      const configuredPassword =
        process.env.ACCESS_ADMIN_PASSWORD || '';

      if (!configuredUser || !configuredPassword) {
        return send(res, 503, {
          error:
            'Admin login is not configured. Add ACCESS_ADMIN_USERNAME and ACCESS_ADMIN_PASSWORD in Vercel Project Settings → Environment Variables, then redeploy.'
        });
      }

      const user = String(body.username || '').trim();
      const password = String(body.password || '');

      if (
        !secureEqual(user, configuredUser) ||
        !secureEqual(password, configuredPassword)
      ) {
        return send(res, 401, {
          error: 'Incorrect username or password.'
        });
      }

      const token = randomId(32);

      await mutate(state => {
        state.adminSessions[token] =
          Date.now() + 7 * 24 * 60 * 60 * 1000;
      });

      res.setHeader('Set-Cookie', [
        cookie(COOKIE_SID, sid, !!process.env.VERCEL, 31536000),
        cookie(
          COOKIE_ADMIN,
          token,
          !!process.env.VERCEL,
          7 * 24 * 60 * 60
        )
      ]);

      return send(res, 200, {
        ok: true,
        admin: true
      });
    }

    if (action === 'logout') {
      if (adminToken) {
        await mutate(state => {
          delete state.adminSessions[adminToken];
        });
      }

      res.setHeader('Set-Cookie', [
        cookie(COOKIE_SID, sid, !!process.env.VERCEL, 31536000),
        cookie(COOKIE_ADMIN, '', !!process.env.VERCEL, 0)
      ]);

      return send(res, 200, { ok: true });
    }

    if (action === 'get') {
      const [collection, id] = splitPath(body.path);

      if (admin) {
        return send(res, 200, {
          exists: !!state.collections[collection]?.[id],
          data: state.collections[collection]?.[id] || null
        });
      }

      if (
        ['decisions', 'directives', 'requests'].includes(collection) &&
        id === sid
      ) {
        return send(res, 200, {
          exists: !!state.collections[collection]?.[id],
          data: state.collections[collection]?.[id] || null
        });
      }

      if (
        collection === 'pages' &&
        state.collections.pages?.[id]
      ) {
        const page = state.collections.pages[id];

        if (page.access === 'open' || admitted(state, sid)) {
          return send(res, 200, {
            exists: true,
            data: page
          });
        }
      }

      return send(res, 403, {
        error: 'Not allowed.'
      });
    }

    if (
      ['set', 'update', 'delete', 'add'].includes(action)
    ) {
      const collection = body.collection;

      if (!allowedCollection(collection)) {
        return send(res, 400, {
          error: 'Invalid collection.'
        });
      }

      let id = body.id;

      if (action === 'add') {
        id = randomId(12);
      }

      if (!id || String(id).length > 180) {
        return send(res, 400, {
          error: 'Invalid document ID.'
        });
      }

      const publicRequest =
        collection === 'requests' &&
        String(id) === sid &&
        ['set', 'update'].includes(action);

      const publicEvent =
        collection === 'events' &&
        action === 'add';

      if (!admin && !publicRequest && !publicEvent) {
        return send(res, 403, {
          error: 'Admin access required.'
        });
      }

      if (publicRequest) {
        const value = body.data || {};

        const clean = {
          seen: Number(value.seen) || Date.now()
        };

        if (value.page !== undefined) {
          clean.page = String(value.page || '').slice(0, 100);
        }

        if (value.type !== undefined) {
          clean.type = String(value.type || '').slice(0, 30);
        }

        if (value.browser !== undefined) {
          clean.browser = String(value.browser || '').slice(0, 40);
        }

        if (value.tz !== undefined) {
          clean.tz = String(value.tz || '').slice(0, 100);
        }

        await mutate(state => {
          const previous =
            state.collections.requests[sid] || {};

          const next = {
            ...clean,
            at: Number(value.at) || previous.at || Date.now()
          };

          state.collections.requests[sid] =
            action === 'update'
              ? { ...previous, ...next }
              : { ...next };
        });
      } else if (publicEvent) {
        const value = body.data || {};

        const clean = {
          t: Number(value.t) || Date.now(),
          type: String(value.type || '').slice(0, 40),
          sid,
          ...Object.fromEntries(
            Object.entries(value)
              .filter(([key]) =>
                !['sid', 't', 'type'].includes(key)
              )
              .slice(0, 12)
          )
        };

        await mutate(state => {
          state.collections.events[id] = clean;

          const keys = Object.keys(state.collections.events);

          if (keys.length > 5000) {
            keys.sort(
              (a, b) =>
                (state.collections.events[a].t || 0) -
                (state.collections.events[b].t || 0)
            );

            for (const key of keys.slice(0, keys.length - 4000)) {
              delete state.collections.events[key];
            }
          }
        });
      } else {
        await mutate(state => {
          const col =
            state.collections[collection] ||
            (state.collections[collection] = {});

          if (action === 'delete') {
            delete col[id];
          } else if (action === 'update') {
            if (!col[id]) {
              throw new Error('Document does not exist.');
            }

            col[id] = {
              ...col[id],
              ...(body.data || {})
            };
          } else {
            col[id] = body.data || {};
          }
        });
      }

      return send(res, 200, {
        ok: true,
        id
      });
    }

    if (action === 'profiles') {
      return send(res, 200, {
        profiles: {}
      });
    }

    return send(res, 400, {
      error: 'Unknown action.'
    });

  } catch (e) {
    console.error('Access API error:', e);

    return send(res, 500, {
      error: e.message || 'Server error.'
    });
  }
}
