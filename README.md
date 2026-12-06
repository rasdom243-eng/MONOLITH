# MONOLITH — Personal Operating System

MONOLITH is a local-first, offline-capable Personal Operating System combining an **SSC 2027 Study Command Center** (NCTB Class 9–10 Bangla version, Rajshahi Board Science), a **JARVIS AI Assistant**, **Monzo-style Personal Finance**, **Payment-Reconciled Business Accounting**, a **Monthly Habit Matrix**, **Tasks & Projects**, **Recurring Reminders with Web Push**, **Encrypted Vault**, **Code Snippets**, **BD Prayer Times & News**, and **Cross-Device Account Sync**.

---

## 1. Local Offline Use vs. Always-On Cloud Sync

### Option A: Standalone Offline Use (No Server Required)
Open `index.html` directly in a modern browser (Desktop, Android, or iPhone), or serve the folder over a local web server.
- All modules save automatically into **IndexedDB** (`MONOLITH_DB`, with `localStorage` fallback and a visible warning banner if browser storage is blocked).
- The **Service Worker** (`sw.js`) caches the app shell (`index.html`, `manifest.webmanifest`, `icon.svg`) for offline loading when served over HTTP/HTTPS.
- **JARVIS AI** runs a built-in deterministic offline assistant over your real local state (`Study`, `Money`, `Business`, `Habits`, `Tasks`, `Reminders`) with zero external keys required.
- For lock-screen alerts without hosting a server, use the **`.ics` Calendar Export** button on any reminder.

### Option B: Always-On Server (Multi-Device Sync, Background Push & LLM-Powered JARVIS)
Requires **Node.js >= 18** (`package.json` uses `express` and `web-push`) and an **HTTPS** domain when connecting mobile devices.

```bash
npm install
cp .env.example .env
npm start
```

Server listens on `PORT` (default `3000`) and automatically resolves either `index.html` or `index(2).html`.

---

## 2. Backend & AI Configuration (`.env`)

Configure server environment variables (see `.env.example`):

| Variable | Purpose |
|---|---|
| `PORT` | HTTP server port (default `3000`). |
| `AUTH_SECRET` | **Recommended in production.** Secret used to sign stateless HMAC-SHA256 auth tokens (auto-generated into `data/push-store.json` if omitted). |
| `VAPID_SUBJECT` | Contact URI for Web Push, e.g. `mailto:you@example.com`. |
| `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY` | Web Push keypair (auto-generated and saved on first run if omitted). |
| `AI_PROVIDER` | Optional LLM provider for `/api/jarvis`: `openai`, `gemini`, or `anthropic`. |
| `AI_API_KEY` | Optional server-side API key. **Never placed in `index.html` or client storage.** If unset, JARVIS uses the offline assistant. |
| `AI_MODEL` | Optional model override (defaults: `gpt-4o-mini`, `gemini-2.5-flash`, or `claude-3-5-sonnet-latest`). |
| `AI_BASE_URL` | Optional OpenAI-compatible base URL. |

Data is stored atomically via temp-file swap in `data/push-store.json` (scrypt salted password hashes, per-user isolated sync state, per-user push subscriptions, and per-user reminders).

---

## 3. Enabling Push Notifications

> Push notifications that wake a closed phone require **HTTPS** (or `http://localhost` during local browser testing). Plain `file://` URLs or non-TLS LAN IPs cannot register Web Push on mobile devices.

### iPhone (iOS 16.4+ / Safari PWA)
1. Deploy MONOLITH to an HTTPS host (e.g., Render, Railway, Fly.io, Cloudflare Tunnel, or a VPS with TLS).
2. Open the HTTPS URL in **Safari** on your iPhone.
3. Tap **Share → Add to Home Screen** and launch MONOLITH from the Home Screen icon.
4. Go to **Settings → Cloud Account & Cross-Device Sync** and **Register** or **Sign In**.
5. Go to **Reminders → Enable Push Notifications**, accept iOS notification permission, and tap **Test Push**.

### Android (Chrome / Edge / Samsung Internet)
1. Open the hosted HTTPS URL in **Chrome** on Android.
2. Tap **Install App** (or Chrome menu **Add to Home screen**) to install the PWA.
3. Sign in under **Settings → Cloud Account & Cross-Device Sync**.
4. Open **Reminders → Enable Push Notifications**, allow notifications when prompted, and verify with **Test Push**.

The server checks due reminders every 15 seconds with scheduler locking, deduplicates sends, advances recurring (`daily`, `weekly`, `monthly`) schedules, cleans up expired (`404`/`410`) push endpoints, and flags unsubscribed due reminders (`missedAt`) rather than dropping them.

---

## 4. Backup & Recovery

1. **Export JSON Backup**: Go to **Settings → Storage Integrity & Complete Backup → Export Full JSON Backup**. Downloads a complete `MONOLITH-backup-YYYY-MM-DD.json` snapshot (your Vault items remain encrypted with your passphrase).
2. **Restore / Merge**: Click **Import & Restore Backup**, choose a `.json` file, review the validated item-count preview, and choose:
   - **Merge (Safe)**: Combines imported records into current state without duplicating existing IDs.
   - **Replace All**: Replaces local state with the backup.
   Before applying either option, MONOLITH automatically downloads a pre-import safety backup (`MONOLITH-pre-import-*.json`).

---

## 5. Verification Suite

Run the included Python verification suite (`tests/run_tests.py`):

```bash
python tests/run_tests.py
```

Or via npm once Node is installed:

```bash
npm test
```
