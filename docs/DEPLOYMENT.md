# SecureVault Release & Cloud Deployment Guide

## 1. Backend Deployment (Render or Railway Free Tier + MongoDB Atlas)

### Prerequisites
- A free **MongoDB Atlas** M0 cluster with Network Access allowing your Render/Railway outbound IPs (or `0.0.0.0/0` for demo).
- A **Render** (Web Service) or **Railway** (Node.js service) account.

### Deployment Steps (Render)
1. Push your repository to GitHub (never commit `.env` or `key.properties`).
2. In Render, click **New + -> Web Service** and connect your GitHub repository.
3. Set **Root Directory** to `backend`.
4. Set **Build Command** to `npm install`.
5. Set **Start Command** to `npm start`.
6. Add the following **Environment Variables** in Render:
   - `NODE_ENV=production`
   - `PORT=5050`
   - `MONGODB_URI=mongodb+srv://<user>:<password>@<cluster>.mongodb.net/securevault?retryWrites=true&w=majority`
   - `JWT_ACCESS_SECRET=<random-64-char-hex>`
   - `JWT_REFRESH_SECRET=<different-random-64-char-hex>`
   - `ADMIN_EMAIL=<your-admin-email>`
   - `ADMIN_PASSWORD_HASH=<bcrypt-hash-from-node-scripts/hash-admin-password.js>`
   - `CORS_ORIGINS=https://your-admin-dashboard.vercel.app`
   - `GOOGLE_CLIENT_ID=<your-google-web-oauth-client-id.apps.googleusercontent.com>`

Once deployed, Render provides an HTTPS URL (e.g., `https://securevault-api.onrender.com`).

---

## 2. Android Release Keystore & Signing (`key.properties`)

1. Generate a release keystore (keep it outside the git repo or gitignored):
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
  --dart-define=API_BASE_URL=https://securevault-api.onrender.com/api/v1 `
  --dart-define=GOOGLE_CLIENT_ID=<your-google-web-client-id>
```

Output APK: `mobile/build/app/outputs/flutter-apk/app-release.apk`
