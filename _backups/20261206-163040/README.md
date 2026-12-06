# MONOLITH

Personal Life OS, Monzo-style Money & Business Ledger, Habit Matrix, SSC 2027 Countdown, Study Tracker, and iPhone Push Reminders.

## Two Ways to Run

### 1. Standalone (Instant Local File)
Open `index.html` directly in any browser. Everything (Monzo money ledger, habits, study, tasks, notes, home, timer) works offline with IndexedDB/localStorage.
- Note: On a local file, browser push cannot wake a closed iPhone app. You can still use **Add to iPhone Calendar (.ics)** on any reminder for native lock-screen alerts without a server.

### 2. Real iPhone Push Notifications (Hosted HTTPS Server)
Apple iOS requires **HTTPS + Home Screen PWA + VAPID Push Server** to deliver notifications when the app is closed.

1. Deploy this folder to any Node.js HTTPS host (Render, Railway, Fly.io, or your own VPS with HTTPS):
   ```bash
   npm install
   npm start
   ```
   *(Optional)* Set `PORT`, `VAPID_SUBJECT`, `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY` in environment variables (if omitted, `server.js` generates and saves VAPID keys automatically in `data/push-store.json`).
2. Open the HTTPS URL in **Safari** on your iPhone (iOS 16.4+).
3. Tap **Share → Add to Home Screen**.
4. Open **MONOLITH** from your Home Screen.
5. Go to **Reminders → Enable iPhone Push** and tap **Test Push**.
6. Any reminder you create syncs its exact timestamp to the server and automatically sends a lock-screen notification to your iPhone when it is due—even when the app is closed.
