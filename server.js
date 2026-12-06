'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const webpush = require('web-push');

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.join(__dirname, 'data');
const STORE_PATH = path.join(DATA_DIR, 'monolith-server.json');

const ARRAY_COLLECTIONS = [
  'businessProfiles', 'tasks', 'projects', 'protocol', 'habits', 'habitLogs',
  'sessions', 'scores', 'mistakes', 'transactions', 'reminders', 'notes',
  'voiceNotes', 'snippets', 'flashcards', 'orders', 'contacts', 'events',
  'bills', 'shopping', 'quickLinks', 'weeklyReviews'
];

/* ============================================================
   ATOMIC PERSISTENT STORE
============================================================ */
function createDefaultStore() {
  return {
    vapid: webpush.generateVAPIDKeys(),
    authSecret: crypto.randomBytes(32).toString('hex'),
    users: {}
  };
}

function ensureStore() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(STORE_PATH)) {
    const fresh = createDefaultStore();
    writeStore(fresh);
  }
}

function readStore() {
  ensureStore();
  try {
    const raw = JSON.parse(fs.readFileSync(STORE_PATH, 'utf8'));
    return {
      vapid: raw.vapid && raw.vapid.publicKey && raw.vapid.privateKey ? raw.vapid : webpush.generateVAPIDKeys(),
      authSecret: raw.authSecret || crypto.randomBytes(32).toString('hex'),
      users: raw.users && typeof raw.users === 'object' ? raw.users : {}
    };
  } catch (_) {
    return createDefaultStore();
  }
}

function writeStore(store) {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = STORE_PATH + '.tmp.' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(store, null, 2), 'utf8');
  fs.renameSync(tmp, STORE_PATH);
}

const bootStore = readStore();
const AUTH_SECRET = process.env.AUTH_SECRET || bootStore.authSecret;
const VAPID_PUBLIC = process.env.VAPID_PUBLIC_KEY || bootStore.vapid.publicKey;
const VAPID_PRIVATE = process.env.VAPID_PRIVATE_KEY || bootStore.vapid.privateKey;
const VAPID_SUBJECT = process.env.VAPID_SUBJECT || 'mailto:monolith@example.com';

if (bootStore.authSecret !== AUTH_SECRET || bootStore.vapid.publicKey !== VAPID_PUBLIC) {
  writeStore({ ...bootStore, authSecret: AUTH_SECRET, vapid: { publicKey: VAPID_PUBLIC, privateKey: VAPID_PRIVATE } });
}

webpush.setVapidDetails(VAPID_SUBJECT, VAPID_PUBLIC, VAPID_PRIVATE);

/* ============================================================
   SECURITY & AUTH HELPERS
============================================================ */
function hashPassword(password, saltHex) {
  const salt = saltHex || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const parts = String(storedHash || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function signToken(payload) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifyToken(token) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) return null;
    const [header, body, sig] = parts;
    const expected = crypto.createHmac('sha256', AUTH_SECRET).update(`${header}.${body}`).digest('base64url');
    const a = Buffer.from(sig);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!data || !data.uid || (data.exp && Date.now() > data.exp)) return null;
    return data;
  } catch (_) {
    return null;
  }
}

function createRateLimiter(maxReq, windowMs) {
  const hits = new Map();
  return (req, res, next) => {
    const ip = req.ip || req.socket?.remoteAddress || 'unknown';
    const now = Date.now();
    const list = (hits.get(ip) || []).filter(t => now - t < windowMs);
    if (list.length >= maxReq) {
      return res.status(429).json({ error: 'Too many requests. Please wait a moment.' });
    }
    list.push(now);
    hits.set(ip, list);
    if (hits.size > 2000) {
      for (const [k, v] of hits.entries()) {
        if (!v.length || now - v[v.length - 1] >= windowMs) hits.delete(k);
      }
    }
    next();
  };
}

function requireAuth(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const claims = verifyToken(token);
  if (!claims) return res.status(401).json({ error: 'Authentication required' });
  const store = readStore();
  const user = store.users[claims.uid];
  if (!user) return res.status(401).json({ error: 'Account not found' });
  req.userId = claims.uid;
  req.deviceId = String(req.headers['x-device-id'] || claims.did || 'web').slice(0, 64);
  next();
}

function ensureUserShape(u) {
  if (!Array.isArray(u.subscriptions)) u.subscriptions = [];
  if (!Array.isArray(u.reminders)) u.reminders = [];
  if (!Array.isArray(u.devices)) u.devices = [];
  if (!u.syncState || typeof u.syncState !== 'object') u.syncState = null;
  return u;
}

/* ============================================================
   CONFLICT-AWARE MERGE HELPERS
============================================================ */
function mergeArrayById(serverArr = [], clientArr = []) {
  const map = new Map();
  for (const item of [...serverArr, ...clientArr]) {
    if (!item || !item.id) continue;
    const prev = map.get(item.id);
    const ts = Math.max(Number(item.updatedAt || 0), Number(item.deletedAt || 0), Number(item.createdAt || 0));
    const prevTs = prev ? Math.max(Number(prev.updatedAt || 0), Number(prev.deletedAt || 0), Number(prev.createdAt || 0)) : -1;
    if (!prev || ts >= prevTs) map.set(item.id, item);
  }
  return [...map.values()];
}

function mergeStudySubjects(serverSubs = [], clientSubs = []) {
  const byId = new Map();
  for (const s of [...serverSubs, ...clientSubs]) {
    if (!s || !s.id) continue;
    const prev = byId.get(s.id);
    if (!prev) {
      byId.set(s.id, s);
      continue;
    }
    const chaps = mergeArrayById(prev.chapters || [], s.chapters || []);
    byId.set(s.id, { ...prev, ...s, chapters: chaps });
  }
  return [...byId.values()];
}

function mergeFullState(serverState, clientState) {
  if (!serverState) return clientState;
  if (!clientState) return serverState;
  const out = { ...serverState, ...clientState };
  const sTs = Number(serverState.updatedAt || 0);
  const cTs = Number(clientState.updatedAt || 0);
  out.settings = cTs >= sTs
    ? { ...(serverState.settings || {}), ...(clientState.settings || {}) }
    : { ...(clientState.settings || {}), ...(serverState.settings || {}) };

  for (const key of ARRAY_COLLECTIONS) {
    out[key] = mergeArrayById(serverState[key] || [], clientState[key] || []);
  }
  out.studySubjects = mergeStudySubjects(serverState.studySubjects || [], clientState.studySubjects || []);
  out.updatedAt = Math.max(sTs, cTs, Date.now());
  return out;
}

function nextOccurrenceMs(ms, repeat) {
  const d = new Date(ms);
  if (repeat === 'daily') d.setDate(d.getDate() + 1);
  else if (repeat === 'weekly') d.setDate(d.getDate() + 7);
  else if (repeat === 'monthly') d.setMonth(d.getMonth() + 1);
  else return null;
  return d.getTime();
}

function mergeRemindersSafe(existing = [], incoming = []) {
  const map = new Map();
  for (const r of existing) {
    if (r && r.id) map.set(r.id, r);
  }
  for (const raw of incoming) {
    if (!raw || !raw.id || !raw.title) continue;
    const triggerAtMs = Number(raw.triggerAtMs);
    if (!Number.isFinite(triggerAtMs)) continue;
    const prev = map.get(raw.id);
    const inUpdated = Number(raw.updatedAt || 0);
    const prevUpdated = Number(prev?.updatedAt || 0);
    if (prev && prevUpdated > inUpdated) continue;
    const repeat = ['daily', 'weekly', 'monthly'].includes(raw.repeat) ? raw.repeat : 'none';
    const changedSchedule = !prev || prev.triggerAtMs !== triggerAtMs || prev.repeat !== repeat;
    const reopened = prev && prev.done && !raw.done;
    map.set(raw.id, {
      id: String(raw.id).slice(0, 80),
      title: String(raw.title).slice(0, 160),
      when: String(raw.when || '').slice(0, 32),
      repeat,
      category: ['general', 'routine', 'study', 'emergency'].includes(raw.category) ? raw.category : 'general',
      triggerAtMs,
      done: Boolean(raw.done),
      deletedAt: raw.deletedAt ? Number(raw.deletedAt) : null,
      updatedAt: inUpdated || Date.now(),
      sentAt: (changedSchedule || reopened) ? null : (prev?.sentAt || null),
      lastSentKey: (changedSchedule || reopened) ? null : (prev?.lastSentKey || null),
      missedAt: (changedSchedule || reopened) ? null : (prev?.missedAt || null)
    });
  }
  return [...map.values()];
}

/* ============================================================
   EXPRESS APP & ROUTES
============================================================ */
const app = express();
app.set('trust proxy', 1);
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  next();
});
app.use(express.json({ limit: '2mb' }));
app.use('/api/', createRateLimiter(180, 60000));

function resolveEntryHtml() {
  const primary = path.join(__dirname, 'index.html');
  if (fs.existsSync(primary)) return primary;
  const fallback = path.join(__dirname, 'index(2).html');
  if (fs.existsSync(fallback)) return fallback;
  return primary;
}

app.get('/', (_req, res) => res.sendFile(resolveEntryHtml()));
app.get('/index.html', (_req, res) => res.sendFile(resolveEntryHtml()));
app.get('/index\\(2\\).html', (_req, res) => res.sendFile(resolveEntryHtml()));
app.get('/sw.js', (_req, res) => {
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache');
  res.sendFile(path.join(__dirname, 'sw.js'));
});
app.get('/manifest.webmanifest', (_req, res) => {
  res.setHeader('Content-Type', 'application/manifest+json; charset=utf-8');
  res.sendFile(path.join(__dirname, 'manifest.webmanifest'));
});
app.get('/icon.svg', (_req, res) => {
  res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
  res.sendFile(path.join(__dirname, 'icon.svg'));
});

app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    aiConfigured: Boolean(process.env.AI_API_KEY),
    aiProvider: process.env.AI_PROVIDER || 'openai',
    pushConfigured: Boolean(VAPID_PUBLIC && VAPID_PRIVATE)
  });
});

app.get('/api/vapid-public-key', (_req, res) => {
  res.json({ publicKey: VAPID_PUBLIC });
});

// Auth Endpoints
const authLimiter = createRateLimiter(20, 60000);

app.post('/api/auth/register', authLimiter, (req, res) => {
  const username = String(req.body?.username || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const deviceId = String(req.body?.deviceId || 'web').slice(0, 64);
  const deviceName = String(req.body?.deviceName || 'Browser').slice(0, 80);

  if (!/^[a-z0-9_.-]{3,32}$/.test(username)) {
    return res.status(400).json({ error: 'Username must be 3-32 characters (letters, numbers, _, ., -).' });
  }
  if (password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  }

  const store = readStore();
  const exists = Object.values(store.users).some(u => u.username === username);
  if (exists) return res.status(409).json({ error: 'Username already exists.' });

  const userId = 'u_' + crypto.randomUUID();
  store.users[userId] = {
    id: userId,
    username,
    passwordHash: hashPassword(password),
    createdAt: Date.now(),
    devices: [{ id: deviceId, name: deviceName, lastSeen: Date.now() }],
    subscriptions: [],
    reminders: [],
    syncState: null
  };
  writeStore(store);

  const token = signToken({ uid: userId, did: deviceId, exp: Date.now() + 30 * 86400000 });
  res.status(201).json({ ok: true, token, user: { id: userId, username } });
});

app.post('/api/auth/login', authLimiter, (req, res) => {
  const username = String(req.body?.username || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const deviceId = String(req.body?.deviceId || 'web').slice(0, 64);
  const deviceName = String(req.body?.deviceName || 'Browser').slice(0, 80);

  const store = readStore();
  const user = Object.values(store.users).find(u => u.username === username);
  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid username or password.' });
  }

  ensureUserShape(user);
  const devIdx = user.devices.findIndex(d => d.id === deviceId);
  const devInfo = { id: deviceId, name: deviceName, lastSeen: Date.now() };
  if (devIdx >= 0) user.devices[devIdx] = devInfo;
  else user.devices.push(devInfo);
  writeStore(store);

  const token = signToken({ uid: user.id, did: deviceId, exp: Date.now() + 30 * 86400000 });
  res.json({ ok: true, token, user: { id: user.id, username: user.username }, devices: user.devices });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  const store = readStore();
  const user = ensureUserShape(store.users[req.userId]);
  res.json({
    ok: true,
    user: { id: user.id, username: user.username },
    devices: user.devices,
    subscriptions: user.subscriptions.length,
    scheduledReminders: user.reminders.filter(r => !r.done && !r.deletedAt && !r.sentAt).length
  });
});

// Device Push Subscriptions (Per-User Isolated)
function isValidPushSub(sub) {
  return Boolean(
    sub &&
    typeof sub.endpoint === 'string' &&
    sub.endpoint.startsWith('https://') &&
    sub.keys &&
    typeof sub.keys.p256dh === 'string' &&
    typeof sub.keys.auth === 'string'
  );
}

app.post('/api/push/subscribe', requireAuth, (req, res) => {
  const sub = req.body?.subscription;
  if (!isValidPushSub(sub)) {
    return res.status(400).json({ error: 'Invalid Web Push subscription payload' });
  }
  const store = readStore();
  const user = ensureUserShape(store.users[req.userId]);
  const existingIdx = user.subscriptions.findIndex(s => s.subscription?.endpoint === sub.endpoint);
  const entry = { deviceId: req.deviceId, subscription: sub, updatedAt: Date.now() };
  if (existingIdx >= 0) user.subscriptions[existingIdx] = entry;
  else user.subscriptions.push(entry);
  writeStore(store);
  res.json({ ok: true, count: user.subscriptions.length });
});

app.post('/api/push/unsubscribe', requireAuth, (req, res) => {
  const endpoint = String(req.body?.endpoint || '');
  if (!endpoint) return res.status(400).json({ error: 'Missing endpoint' });
  const store = readStore();
  const user = ensureUserShape(store.users[req.userId]);
  user.subscriptions = user.subscriptions.filter(s => s.subscription?.endpoint !== endpoint);
  writeStore(store);
  res.json({ ok: true, count: user.subscriptions.length });
});

app.post('/api/push/test', requireAuth, async (req, res) => {
  const result = await sendToUserSubscribers(req.userId, {
    title: 'MONOLITH · JARVIS Push Active',
    body: 'Encrypted background push notifications are verified for your device.',
    tag: 'monolith-test-' + Date.now(),
    url: '/#reminders'
  });
  res.json({ ok: true, ...result });
});

app.post('/api/push/emergency', requireAuth, createRateLimiter(20, 60000), async (req, res) => {
  const message = String(req.body?.message || 'Immediate Emergency Alert triggered from MONOLITH.').trim().slice(0, 240);
  const title = String(req.body?.title || '🚨 EMERGENCY ALERT · MONOLITH').trim().slice(0, 80);
  const result = await sendToUserSubscribers(req.userId, {
    title,
    body: message,
    urgent: true,
    category: 'emergency',
    tag: 'monolith-emergency-' + Date.now(),
    url: '/#reminders'
  });
  res.json({ ok: true, ...result });
});

// Safe Per-User Reminder Sync
app.post('/api/reminders/sync', requireAuth, (req, res) => {
  const incoming = Array.isArray(req.body?.reminders) ? req.body.reminders : [];
  if (incoming.length > 500) return res.status(400).json({ error: 'Too many reminders in one sync' });
  const store = readStore();
  const user = ensureUserShape(store.users[req.userId]);
  user.reminders = mergeRemindersSafe(user.reminders, incoming);
  writeStore(store);
  res.json({ ok: true, reminders: user.reminders });
});

// Cross-Device Conflict-Aware Full State Sync
app.get('/api/sync/pull', requireAuth, (req, res) => {
  const store = readStore();
  const user = ensureUserShape(store.users[req.userId]);
  res.json({ ok: true, state: user.syncState, serverTime: Date.now() });
});

app.post('/api/sync/push', requireAuth, (req, res) => {
  const incomingState = req.body?.state;
  if (!incomingState || typeof incomingState !== 'object') {
    return res.status(400).json({ error: 'Missing state object' });
  }
  const store = readStore();
  const user = ensureUserShape(store.users[req.userId]);
  user.syncState = mergeFullState(user.syncState, incomingState);
  if (Array.isArray(user.syncState.reminders)) {
    const remInputs = user.syncState.reminders.map(r => ({
      ...r,
      triggerAtMs: r.triggerAtMs || (r.when ? Date.parse(r.when) : null)
    })).filter(r => Number.isFinite(r.triggerAtMs));
    user.reminders = mergeRemindersSafe(user.reminders, remInputs);
  }
  const devIdx = user.devices.findIndex(d => d.id === req.deviceId);
  if (devIdx >= 0) user.devices[devIdx].lastSeen = Date.now();
  writeStore(store);
  res.json({ ok: true, state: user.syncState, serverTime: Date.now() });
});

/* ============================================================
   SERVER-SIDE JARVIS AI PROXY (Secrets kept strictly on server)
============================================================ */
const jarvisLimiter = createRateLimiter(30, 60000);

app.post('/api/jarvis', requireAuth, jarvisLimiter, async (req, res) => {
  const apiKey = process.env.AI_API_KEY;
  if (!apiKey) {
    return res.json({ ok: true, mode: 'local-fallback', reply: null, actions: [] });
  }

  const message = String(req.body?.message || '').trim().slice(0, 2000);
  const history = Array.isArray(req.body?.history) ? req.body.history.slice(-8) : [];
  const contextSnapshot = req.body?.contextSnapshot || {};
  if (!message) return res.status(400).json({ error: 'Empty message' });

  const systemPrompt = [
    'You are JARVIS, the personal operating system assistant inside MONOLITH.',
    'Use ONLY the factual user state snapshot provided below. Never invent numbers, grades, or tasks.',
    'Respond concisely in JSON: {"reply":"string","actions":[{"type":"create_reminder|create_task|record_income|record_expense|navigate|create_study_plan","params":{},"requiresConfirmation":boolean}]}.',
    'Set requiresConfirmation=true for any financial mutation or deletion.',
    'User Snapshot: ' + JSON.stringify(contextSnapshot).slice(0, 12000)
  ].join('\n');

  const provider = (process.env.AI_PROVIDER || 'openai').toLowerCase();
  const model = process.env.AI_MODEL || (provider === 'gemini' ? 'gemini-2.5-flash' : provider === 'anthropic' ? 'claude-3-5-sonnet-latest' : 'gpt-4o-mini');

  try {
    let rawText = '';
    if (provider === 'gemini') {
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
      const contents = [
        ...history.map(h => ({ role: h.role === 'assistant' ? 'model' : 'user', parts: [{ text: String(h.text || '').slice(0, 1000) }] })),
        { role: 'user', parts: [{ text: message }] }
      ];
      const r = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ systemInstruction: { parts: [{ text: systemPrompt }] }, contents, generationConfig: { responseMimeType: 'application/json' } })
      });
      const j = await r.json();
      rawText = j?.candidates?.[0]?.content?.parts?.[0]?.text || '';
    } else if (provider === 'anthropic') {
      const r = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-api-key': apiKey, 'anthropic-version': '2023-06-01' },
        body: JSON.stringify({
          model, max_tokens: 700, system: systemPrompt,
          messages: [...history.map(h => ({ role: h.role === 'assistant' ? 'assistant' : 'user', content: String(h.text || '').slice(0, 1000) })), { role: 'user', content: message }]
        })
      });
      const j = await r.json();
      rawText = j?.content?.[0]?.text || '';
    } else {
      const base = process.env.AI_BASE_URL || 'https://api.openai.com/v1';
      const r = await fetch(`${base.replace(/\/$/, '')}/chat/completions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${apiKey}` },
        body: JSON.stringify({
          model,
          response_format: { type: 'json_object' },
          messages: [
            { role: 'system', content: systemPrompt },
            ...history.map(h => ({ role: h.role === 'assistant' ? 'assistant' : 'user', content: String(h.text || '').slice(0, 1000) })),
            { role: 'user', content: message }
          ]
        })
      });
      const j = await r.json();
      rawText = j?.choices?.[0]?.message?.content || '';
    }

    let parsed = null;
    try { parsed = JSON.parse(rawText); } catch (_) {}
    if (!parsed || typeof parsed.reply !== 'string') {
      return res.json({ ok: true, mode: 'local-fallback', reply: null, actions: [] });
    }
    res.json({
      ok: true,
      mode: provider,
      reply: parsed.reply,
      actions: Array.isArray(parsed.actions) ? parsed.actions : []
    });
  } catch (_) {
    res.json({ ok: true, mode: 'local-fallback', reply: null, actions: [] });
  }
});

/* ============================================================
   HARDENED PUSH DELIVERY & LOCKED SCHEDULER
============================================================ */
async function sendToUserSubscribers(userId, payload) {
  const store = readStore();
  const user = ensureUserShape(store.users[userId]);
  if (!user.subscriptions.length) return { sent: 0, removed: 0 };

  const pushOpts = {
    urgency: payload && payload.urgent ? 'high' : 'normal',
    TTL: payload && payload.urgent ? 300 : 86400
  };
  let sent = 0;
  const valid = [];
  for (const entry of user.subscriptions) {
    try {
      await webpush.sendNotification(entry.subscription, JSON.stringify(payload), pushOpts);
      valid.push(entry);
      sent++;
    } catch (err) {
      const status = err && err.statusCode;
      if (status !== 404 && status !== 410) valid.push(entry);
    }
  }
  if (valid.length !== user.subscriptions.length) {
    const latest = readStore();
    ensureUserShape(latest.users[userId]).subscriptions = valid;
    writeStore(latest);
  }
  return { sent, removed: user.subscriptions.length - valid.length };
}

let schedulerRunning = false;

async function runReminderScheduler() {
  if (schedulerRunning) return;
  schedulerRunning = true;
  try {
    const now = Date.now();
    const store = readStore();
    let dirty = false;

    for (const [userId, rawUser] of Object.entries(store.users)) {
      const user = ensureUserShape(rawUser);
      const due = user.reminders.filter(r => !r.done && !r.deletedAt && !r.sentAt && !r.missedAt && r.triggerAtMs <= now);
      if (!due.length) continue;

      for (const rem of due) {
        const dedupKey = `${rem.id}:${rem.triggerAtMs}`;
        if (rem.lastSentKey === dedupKey) continue;

        if (!user.subscriptions.length) {
          if (rem.repeat && rem.repeat !== 'none') {
            let nextMs = nextOccurrenceMs(rem.triggerAtMs, rem.repeat);
            while (nextMs && nextMs <= now) nextMs = nextOccurrenceMs(nextMs, rem.repeat);
            if (nextMs) {
              rem.triggerAtMs = nextMs;
              rem.sentAt = null;
              rem.missedAt = null;
            }
          } else {
            rem.missedAt = now;
          }
          dirty = true;
          continue;
        }

        const cat = rem.category || 'general';
        const pushTitle = cat === 'emergency'
          ? '🚨 MONOLITH EMERGENCY'
          : cat === 'routine'
            ? 'MONOLITH · Routine Time'
            : cat === 'study'
              ? 'MONOLITH · Study Time'
              : 'MONOLITH · Reminder';
        const res = await sendToUserSubscribers(userId, {
          title: pushTitle,
          body: rem.title,
          urgent: cat === 'emergency',
          category: cat,
          tag: 'monolith-rem-' + rem.id,
          url: cat === 'study' ? '/#study' : '/#reminders'
        });

        rem.lastSentKey = dedupKey;
        if (res.sent > 0) {
          if (rem.repeat && rem.repeat !== 'none') {
            let nextMs = nextOccurrenceMs(rem.triggerAtMs, rem.repeat);
            while (nextMs && nextMs <= now) nextMs = nextOccurrenceMs(nextMs, rem.repeat);
            if (nextMs) {
              rem.triggerAtMs = nextMs;
              rem.sentAt = null;
              rem.lastSentKey = null;
            } else {
              rem.sentAt = now;
            }
          } else {
            rem.sentAt = now;
          }
        } else {
          rem.missedAt = now;
        }
        dirty = true;
      }
    }

    if (dirty) writeStore(store);
  } finally {
    schedulerRunning = false;
  }
}

setInterval(() => {
  runReminderScheduler().catch(err => console.error('Scheduler error:', err.message));
}, 15000);

app.use((err, _req, res, _next) => {
  console.error('Server error:', err.message);
  res.status(500).json({ error: 'Internal server error' });
});

app.listen(PORT, () => {
  console.log(`MONOLITH server listening on port ${PORT}`);
});
