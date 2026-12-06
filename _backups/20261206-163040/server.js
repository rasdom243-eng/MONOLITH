'use strict';

const fs = require('fs');
const path = require('path');
const express = require('express');
const webpush = require('web-push');

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.join(__dirname, 'data');
const STORE_PATH = path.join(DATA_DIR, 'push-store.json');

function ensureStore() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(STORE_PATH)) {
    const keys = webpush.generateVAPIDKeys();
    fs.writeFileSync(
      STORE_PATH,
      JSON.stringify({ vapid: keys, subscriptions: [], reminders: [] }, null, 2),
      'utf8'
    );
  }
}

function readStore() {
  ensureStore();
  try {
    const raw = JSON.parse(fs.readFileSync(STORE_PATH, 'utf8'));
    return {
      vapid: raw.vapid || webpush.generateVAPIDKeys(),
      subscriptions: Array.isArray(raw.subscriptions) ? raw.subscriptions : [],
      reminders: Array.isArray(raw.reminders) ? raw.reminders : []
    };
  } catch (_) {
    const keys = webpush.generateVAPIDKeys();
    return { vapid: keys, subscriptions: [], reminders: [] };
  }
}

function writeStore(store) {
  ensureStore();
  fs.writeFileSync(STORE_PATH, JSON.stringify(store, null, 2), 'utf8');
}

function nextOccurrenceMs(ms, repeat) {
  const d = new Date(ms);
  if (repeat === 'daily') d.setDate(d.getDate() + 1);
  else if (repeat === 'weekly') d.setDate(d.getDate() + 7);
  else if (repeat === 'monthly') d.setMonth(d.getMonth() + 1);
  else return null;
  return d.getTime();
}

const initialStore = readStore();
const vapidPublicKey = process.env.VAPID_PUBLIC_KEY || initialStore.vapid.publicKey;
const vapidPrivateKey = process.env.VAPID_PRIVATE_KEY || initialStore.vapid.privateKey;
const vapidSubject = process.env.VAPID_SUBJECT || 'mailto:monolith@example.com';

if (!process.env.VAPID_PUBLIC_KEY || !process.env.VAPID_PRIVATE_KEY) {
  writeStore({ ...initialStore, vapid: { publicKey: vapidPublicKey, privateKey: vapidPrivateKey } });
}

webpush.setVapidDetails(vapidSubject, vapidPublicKey, vapidPrivateKey);

const app = express();
app.use(express.json({ limit: '2mb' }));

app.get('/', (_req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/index.html', (_req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/sw.js', (_req, res) => {
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache');
  res.sendFile(path.join(__dirname, 'sw.js'));
});
app.get('/manifest.webmanifest', (_req, res) => {
  res.setHeader('Content-Type', 'application/manifest+json; charset=utf-8');
  res.sendFile(path.join(__dirname, 'manifest.webmanifest'));
});

app.get('/api/health', (_req, res) => {
  const store = readStore();
  res.json({
    ok: true,
    subscriptions: store.subscriptions.length,
    scheduledReminders: store.reminders.filter(r => !r.done && !r.sentAt).length
  });
});

app.get('/api/vapid-public-key', (_req, res) => {
  res.json({ publicKey: vapidPublicKey });
});

app.post('/api/push/subscribe', (req, res) => {
  const sub = req.body && req.body.subscription;
  if (!sub || !sub.endpoint) {
    return res.status(400).json({ error: 'Invalid push subscription' });
  }
  const store = readStore();
  if (!store.subscriptions.some(s => s.endpoint === sub.endpoint)) {
    store.subscriptions.push(sub);
    writeStore(store);
  }
  res.json({ ok: true, count: store.subscriptions.length });
});

app.post('/api/push/unsubscribe', (req, res) => {
  const endpoint = req.body && req.body.endpoint;
  if (!endpoint) return res.status(400).json({ error: 'Missing endpoint' });
  const store = readStore();
  store.subscriptions = store.subscriptions.filter(s => s.endpoint !== endpoint);
  writeStore(store);
  res.json({ ok: true, count: store.subscriptions.length });
});

app.post('/api/reminders/sync', (req, res) => {
  const incoming = Array.isArray(req.body && req.body.reminders) ? req.body.reminders : [];
  const store = readStore();
  const prevById = new Map(store.reminders.map(r => [r.id, r]));

  store.reminders = incoming
    .filter(r => r && r.id && r.title && Number.isFinite(Number(r.triggerAtMs)))
    .map(r => {
      const prev = prevById.get(r.id);
      const triggerAtMs = Number(r.triggerAtMs);
      const repeat = ['daily', 'weekly', 'monthly'].includes(r.repeat) ? r.repeat : 'none';
      const changedTime = !prev || prev.triggerAtMs !== triggerAtMs || prev.repeat !== repeat;
      const reopened = prev && prev.done && !r.done;
      return {
        id: String(r.id),
        title: String(r.title).slice(0, 160),
        when: String(r.when || ''),
        repeat,
        triggerAtMs,
        done: Boolean(r.done),
        sentAt: (changedTime || reopened) ? null : (prev?.sentAt || null)
      };
    });

  writeStore(store);
  res.json({ ok: true, count: store.reminders.length });
});

async function sendToAllSubscribers(payload) {
  const store = readStore();
  if (!store.subscriptions.length) return { sent: 0, removed: 0 };

  let sent = 0;
  const valid = [];
  for (const sub of store.subscriptions) {
    try {
      await webpush.sendNotification(sub, JSON.stringify(payload));
      valid.push(sub);
      sent++;
    } catch (err) {
      const status = err && err.statusCode;
      if (status !== 404 && status !== 410) {
        valid.push(sub);
      }
    }
  }
  if (valid.length !== store.subscriptions.length) {
    store.subscriptions = valid;
    writeStore(store);
  }
  return { sent, removed: store.subscriptions.length - valid.length };
}

app.post('/api/push/test', async (_req, res) => {
  const result = await sendToAllSubscribers({
    title: 'MONOLITH Reminder Test',
    body: 'iPhone background push notifications are active.',
    tag: 'monolith-test-' + Date.now(),
    url: '/#reminders'
  });
  res.json({ ok: true, ...result });
});

async function runReminderScheduler() {
  const now = Date.now();
  const store = readStore();
  const due = store.reminders.filter(r => !r.done && !r.sentAt && r.triggerAtMs <= now);
  if (!due.length) return;

  for (const rem of due) {
    const res = await sendToAllSubscribers({
      title: 'MONOLITH Reminder',
      body: rem.title,
      tag: 'monolith-rem-' + rem.id,
      url: '/#reminders'
    });
    if (res.sent > 0) {
      if (rem.repeat && rem.repeat !== 'none') {
        let nextMs = nextOccurrenceMs(rem.triggerAtMs, rem.repeat);
        while (nextMs && nextMs <= now) nextMs = nextOccurrenceMs(nextMs, rem.repeat);
        if (nextMs) {
          rem.triggerAtMs = nextMs;
          rem.sentAt = null;
        } else {
          rem.sentAt = Date.now();
        }
      } else {
        rem.sentAt = Date.now();
      }
    }
  }
  writeStore(store);
}

setInterval(() => {
  runReminderScheduler().catch(err => console.error('Scheduler error:', err));
}, 15000);

app.listen(PORT, () => {
  console.log(`MONOLITH push server listening on port ${PORT}`);
});
