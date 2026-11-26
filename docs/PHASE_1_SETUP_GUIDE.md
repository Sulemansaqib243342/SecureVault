# Phase 1: Environment Setup Guide (Beginner-Friendly)
**SecureVault - Mobile Cybersecurity Suite**  
**Developer:** Suleman, BS IT, Air University, Islamabad

---

## ✅ Prerequisites Checklist

Before writing any code, you need these tools installed on your Windows PC. Here's exactly what to install and how.

---

## 1. Flutter SDK + Dart (Mobile App Development)

### Step 1: Download Flutter
1. Go to: https://docs.flutter.dev/get-started/install/windows/mobile
2. Click **"Download Flutter SDK"** (zip file, ~1 GB)
3. Extract to `C:\flutter` (do NOT put inside `Program Files` — spaces in path cause issues)

### Step 2: Add Flutter to System PATH
1. Press `Win + S`, search **"Environment Variables"**
2. Click **"Edit the system environment variables"**
3. Click **"Environment Variables..."** button
4. Under **"User variables"**, find `Path`, click **Edit**
5. Click **New**, add: `C:\flutter\bin`
6. Click OK on all dialogs

### Step 3: Verify Installation
Open a **new** PowerShell window and run:
```powershell
flutter --version
dart --version
```

**Expected output:**
```
Flutter 3.47.x • channel stable
Dart SDK version: 3.13.x
```

---

## 2. Android Studio (Android Emulator + Build Tools)

### Step 1: Download & Install
1. Go to: https://developer.android.com/studio
2. Download and run the installer
3. During setup, ensure these are checked:
   - ✅ Android SDK
   - ✅ Android SDK Command-line Tools
   - ✅ Android SDK Build-Tools
   - ✅ Android Emulator

### Step 2: Create an Android Emulator
1. Open Android Studio → **More Actions** → **Virtual Device Manager**
2. Click **Create Device**
3. Select **Pixel 7** (or any phone)
4. Download system image: **API 34 (Android 14)** — Recommended
5. Click **Finish**, then click the ▶️ play button to launch emulator

### Step 3: Accept Android Licenses
In PowerShell:
```powershell
flutter doctor --android-licenses
```
Type `y` and press Enter for each license.

### Step 4: Run Flutter Doctor
```powershell
flutter doctor
```
You should see all green checkmarks (✅). If any are red, follow the instructions shown.

---

## 3. Node.js + npm (Backend API)

### Step 1: Download & Install
1. Go to: https://nodejs.org/
2. Download **LTS version** (the green button)
3. Run the installer with all default options

### Step 2: Verify
```powershell
node --version    # Should show v22.x.x or v24.x.x
npm --version     # Should show 10.x.x or 11.x.x
```

---

## 4. MongoDB Atlas (Free Cloud Database)

### Step 1: Create Account (FREE - No Credit Card Required!)
1. Go to: https://www.mongodb.com/cloud/atlas/register
2. Sign up with **Google** or email (completely free)
3. Choose the **FREE "M0" cluster** (Shared tier)

### Step 2: Create a Cluster
1. After signup, click **"Build a Database"**
2. Select **FREE - Shared (M0)**
3. Choose provider: **AWS** → Region: closest to Pakistan (e.g., Mumbai `ap-south-1`)
4. Cluster name: `SecureVaultCluster` (or leave default)
5. Click **Create Cluster** (takes 1-3 minutes to provision)

### Step 3: Create a Database User
1. Go to **Database Access** (left sidebar)
2. Click **"Add New Database User"**
3. Authentication: **Password**
4. Username: `securevault_admin`
5. Password: (create a strong password, **save it!**)
6. Database User Privileges: **Read and write to any database**
7. Click **Add User**

### Step 4: Whitelist Your IP Address
1. Go to **Network Access** (left sidebar)
2. Click **"Add IP Address"**
3. Click **"Allow Access from Anywhere"** (for development only)
   - This adds `0.0.0.0/0`
4. Click **Confirm**

> [!WARNING]
> "Allow Access from Anywhere" is fine for a university project. In production, you would restrict to specific IPs.

### Step 5: Get Your Connection String
1. Go to **Database** (left sidebar)
2. Click **"Connect"** on your cluster
3. Choose **"Drivers"** → **Node.js**
4. Copy the connection string. It looks like:
   ```
   mongodb+srv://securevault_admin:<password>@securevaultcluster.xxxxx.mongodb.net/?retryWrites=true&w=majority
   ```
5. Replace `<password>` with your actual password
6. Add database name after `.net/`: 
   ```
   mongodb+srv://securevault_admin:YOUR_PASSWORD@securevaultcluster.xxxxx.mongodb.net/securevault?retryWrites=true&w=majority
   ```

### Step 6: Configure Backend .env File
1. Navigate to `d:\Projects\Secure Vault\backend\`
2. Copy `.env.example` to `.env`:
   ```powershell
   Copy-Item ".env.example" ".env"
   ```
3. Open `.env` in any text editor
4. Paste your MongoDB connection string into `MONGODB_URI=`
5. Generate JWT secrets (use any random string generator or type random characters)

---

## 5. VS Code (Recommended Code Editor)

### Step 1: Download & Install
1. Go to: https://code.visualstudio.com/
2. Download and install

### Step 2: Install Essential Extensions
Open VS Code, press `Ctrl+Shift+X` (Extensions), and install:
- **Flutter** (by Dart Code team) — Dart + Flutter support
- **Dart** (by Dart Code team) — Dart language support
- **ES7+ React/Redux/React-Native Snippets** — React development
- **Thunder Client** (or Postman) — API testing
- **MongoDB for VS Code** — Database browsing

---

## 6. Project Structure Verification

After setup, your project folder should look like this:

```
d:\Projects\Secure Vault\
├── docs\                      ← Architecture documents (Phase 0)
├── mobile\                    ← Flutter app (created by flutter create)
│   ├── android\               ← Android native code
│   ├── lib\                   ← Dart source code
│   │   ├── core\              ← Crypto, storage, network, utils
│   │   ├── features\          ← Feature modules (vault, breach, etc.)
│   │   └── widgets\           ← Reusable UI components
│   ├── assets\                ← Images and icons
│   └── pubspec.yaml           ← Flutter dependencies
├── backend\                   ← Node.js REST API
│   ├── src\                   ← Server source code
│   ├── package.json           ← npm dependencies
│   ├── .env.example           ← Environment template
│   └── .env                   ← Your local secrets (NEVER commit this!)
└── admin\                     ← React admin dashboard
    ├── src\                   ← React components
    └── package.json           ← npm dependencies
```

---

## 7. Quick Verification Commands

Run these commands one by one to verify everything works:

```powershell
# 1. Check Flutter
flutter doctor

# 2. Check Node.js backend
cd "d:\Projects\Secure Vault\backend"
npm list --depth=0

# 3. Check React admin
cd "d:\Projects\Secure Vault\admin"
npm list --depth=0

# 4. Check Flutter dependencies
cd "d:\Projects\Secure Vault\mobile"
flutter pub get

# 5. List connected Android devices/emulators
flutter devices
```

---

## 8. Common Errors and Fixes

| Error | Cause | Fix |
| :--- | :--- | :--- |
| `flutter: command not found` | Flutter not in PATH | Add `C:\flutter\bin` to your System PATH and restart PowerShell |
| `No connected devices` | No emulator running | Open Android Studio → Virtual Device Manager → Start an emulator |
| `Android license status unknown` | Licenses not accepted | Run `flutter doctor --android-licenses` and accept all |
| `MONGODB_URI` connection fails | IP not whitelisted | Go to MongoDB Atlas → Network Access → Add your IP or allow `0.0.0.0/0` |
| `npm ERR! code ENOENT` | Wrong directory | Make sure you `cd` into the correct folder before running `npm install` |
| `Gradle build failed` | Old Java version | Ensure Java 17+ is installed; set `JAVA_HOME` environment variable |
| `pub get failed` | Network issue / wrong package name | Check internet connection; verify package names on pub.dev |

---

## 9. Viva Summary - What You Should Know About Phase 1

1. **Flutter** is a cross-platform UI framework by Google; we use it to write one codebase that compiles to native Android.
2. **Dart** is Flutter's programming language — it supports strong typing, async/await, and compiles to native ARM code.
3. **Node.js** runs JavaScript on the server; Express is a web framework that handles HTTP requests and routing.
4. **MongoDB Atlas** is a NoSQL cloud database — it stores documents as JSON-like objects (BSON), not rows like SQL.
5. **Why three separate projects?** This is a 3-tier architecture: Presentation (Flutter), Application Logic (Node.js), and Data (MongoDB) — each layer is independently scalable and testable.
