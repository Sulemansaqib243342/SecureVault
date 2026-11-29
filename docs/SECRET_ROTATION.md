# Secret Rotation & Git History Cleanup Guide

Because earlier commits in the public repository contained development credentials (a former default admin password, a personal Gmail address, and local `.env` values), **rotate all affected secrets** and optionally scrub git history.

---

## 1. Secrets You Must Rotate Immediately

1. **MongoDB Atlas Database User & Password:**
   - Open MongoDB Atlas → **Database Access** → delete or update the old password for your DB user.
   - Update `MONGODB_URI` in Vercel Environment Variables and local `backend/.env`.
2. **JWT Signing Secrets (`JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`, `JWT_ADMIN_SECRET`):**
   - Generate three **distinct** 64-character hex secrets:
     ```powershell
     node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
     ```
   - Update all three in Vercel Environment Variables and redeploy. (This invalidates all previously issued tokens.)
3. **Admin Dashboard Password (`ADMIN_PASSWORD_HASH`):**
   - Generate a new bcrypt hash:
     ```powershell
     cd backend
     node scripts/hash-admin-password.js "<YourNewStrongPassword>"
     ```
   - Update `ADMIN_PASSWORD_HASH` in Vercel and local `backend/.env`.
4. **Google OAuth Client (if secret was ever pasted/exposed):**
   - In Google Cloud Console → **Credentials** → reset the Web Client Secret (or create a fresh OAuth Client ID and update `GOOGLE_CLIENT_ID`).

---

## 2. Cleaning Git History (Optional — Run Manually)

> **Warning:** Rewriting git history changes all commit hashes and requires `git push --force`. Anyone who forked or cloned the repo—and GitHub's pull/commit caches—may still retain old commits. For a public repo, **rotating the secrets above is mandatory** even if you rewrite history.

### Option A: `git filter-repo` (Recommended)
1. Install `git-filter-repo` (`pip install git-filter-repo`).
2. Make a fresh clone and create a `replacements.txt` file listing old strings (`old_secret==>REDACTED`).
3. Run:
   ```bash
   git filter-repo --replace-text replacements.txt --force
   git remote add origin https://github.com/<USER>/SecureVault.git
   git push --force --all
   git push --force --tags
   ```

### Option B: Clean New Repository (Simplest)
1. Create a fresh GitHub repository.
2. Copy the current clean working tree (excluding `.env`, `*.jks`, `key.properties`), run `git init`, `git commit`, and push to the new repository, then archive/delete the old repository.
