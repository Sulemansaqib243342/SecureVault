# SecureVault Release & Cloud Deployment Guide

## 1. Primary Backend Deployment Target: Vercel (Zero-Card Free Tier + MongoDB Atlas)

SecureVault uses **Vercel** (`backend/vercel.json`) as its primary cloud deployment target so the API runs over HTTPS with zero credit card requirements.

### Prerequisites
- A free **MongoDB Atlas** M0 cluster with Network Access allowing Vercel serverless IPs (`0.0.0.0/0` for demo).
- A **Vercel** account linked to your GitHub repository.

### Deployment Steps (Vercel)
1. Push your repository to GitHub (never commit `.env` or `key.properties`).
2. In Vercel, click **Add New → Project** and import your GitHub repository.
3. Set **Root Directory** to `backend` (Framework Preset: `Express`).
4. Add the following **Environment Variables** in Vercel:
   - `NODE_ENV=production`
   - `PORT=5050`
   - `TRUST_PROXY=1` *(required so `req.ip` and `express-rate-limit` read the real client IP behind Vercel's proxy)*
   - `MONGODB_URI=mongodb+srv://<user>:<password>@<cluster>.mongodb.net/securevault?retryWrites=true&w=majority`
   - `JWT_ACCESS_SECRET=<random-64-char-hex>`
   - `JWT_REFRESH_SECRET=<different-random-64-char-hex>`
   - `JWT_ADMIN_SECRET=<third-distinct-random-64-char-hex>`
   - `ADMIN_EMAIL=<your-admin-email>`
   - `ADMIN_PASSWORD_HASH=<bcrypt-hash-from-node-scripts/hash-admin-password.js>`
   - `CORS_ORIGINS=http://localhost:5173` *(add your deployed admin URL if hosted)*
   - `GOOGLE_CLIENT_ID=<your-google-web-oauth-client-id.apps.googleusercontent.com>`
5. Click **Deploy**. Verify `https://<your-project>.vercel.app/api/v1/health` returns `{"success":true,"status":"ONLINE"}`.

### Serverless Rate-Limiting Limitation (Honest Disclosure)
`express-rate-limit` defaults to an **in-memory `MemoryStore`**. On Vercel's ephemeral serverless functions, each warm container maintains its own memory, so rate limits are enforced per-instance rather than globally across concurrent instances. For strict global rate limiting across serverless instances, configure a shared Redis or MongoDB store (documented in `docs/FUTURE_WORK.md`).

---

## 2. Android Release Keystore & Signing (`key.properties`)

1. Generate a release keystore (keep it outside git / gitignored):
   ```powershell
   keytool -genkey -v -keystore "d:\Projects\Secure Vault\mobile\android\securevault-release.jks" `
     -keyalg RSA -keysize 2048 -validity 10000 -alias securevault
   ```
2. Create `mobile/android/key.properties` (already gitignored):
   ```properties
   storePassword=<YOUR_STORE_PASSWORD>
   keyPassword=<YOUR_KEY_PASSWORD>
   keyAlias=securevault
   storeFile=../securevault-release.jks
   ```

---

## 3. Building the Release APK (HTTPS Enforced + R8 Minified)

Release builds enforce `https://` for `API_BASE_URL` and enable R8 code shrinking/minification:

```powershell
cd "d:\Projects\Secure Vault\mobile"
flutter build apk --release `
  --dart-define=API_BASE_URL=https://securevault001.vercel.app/api/v1 `
  --dart-define=GOOGLE_CLIENT_ID=<your-google-web-client-id>
```

Output APK: `mobile/build/app/outputs/flutter-apk/app-release.apk`
