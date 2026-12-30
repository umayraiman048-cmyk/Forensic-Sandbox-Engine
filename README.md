# Mobile App Sandbox Forensics Engine

**Automatic Data Extraction and Evidence Determination Engine from Mobile Application Sandbox for Digital Forensics**

Final Year Project, Bachelor of Computer Science (Computer Systems Security),
Universiti Pertahanan Nasional Malaysia (UPNM), 2026/2027.

---

## What does this program do?

When you use an app on an Android phone, for example send a chat message, the app saves
data in a private folder called its **sandbox**. That folder can hold thousands of files, so
it is hard to know which ones are evidence.

This program finds the evidence files for you, in two steps:

```
Step 1                   You use the app            Step 2
Take a "before"   --->   (send a message,   --->    Take an "after" snapshot, compare,
snapshot                  change a setting)         and save the files that changed
```

The files that changed are the files that hold the evidence of what you did. The program
copies only those files to your computer, with a report.

> **Use test accounts on an Android emulator only.** Do not use real accounts or real
> personal data. Nothing private is stored in this repository.

---

## Words explained

| Word | Simple meaning |
|---|---|
| **Emulator** | A pretend Android phone that runs on your computer |
| **Sandbox** | The private folder where an app keeps its data (`/data/data/<app name>/`) |
| **Snapshot** | A list of every file in the sandbox, with a "fingerprint" (hash) of each file |
| **ADB** | A tool that lets your computer talk to the emulator. It is already inside the .exe |
| **Root** | Permission to read private folders. The emulator image in Part 1 gives you this |
| **Evidence file** | A changed file of a useful type, such as `.db`, `.xml`, `.json` or `.log` |

---

## What you need

- [ ] A Windows 10 or 11 computer
- [ ] **Android Studio** (free): https://developer.android.com/studio
- [ ] An emulator that uses a **Google APIs** image (Part 1 shows how)
- [ ] A test app on the emulator, for example Telegram or Instagram, with a test account
- [ ] The program: `MobileSandboxForensicEngine.exe` (Part 2, Step 1)

You do **not** need to install Python or ADB to use the .exe.

---

## Part 1: Set up the emulator (do this once)

1. Install and open **Android Studio**.
2. Click **More Actions**, then **Virtual Device Manager**, then **Create Device**.
3. Choose a phone, for example **Pixel 6**, and click **Next**.
4. Choose a system image: **Android 14 (API 34)**, and make sure it says **Google APIs**.
   Click **Download** next to it if needed.
   **Do not choose an image that says "Google Play"**, because it does not allow root access.
5. Click **Next**, then **Finish**.
6. Click the green **play** button to start the emulator. Wait until you see the phone's
   home screen.
7. Put a test app on the emulator. Use the buttons inside the program (Part 2, Step 6):
   **Download APK Online...** to get the app file, then **Sideload Local APK/APKM/XAPK...**
   to install it. Open the app and sign in with a test account.

---

## Part 2: Run the .exe, step by step

1. **Download the program.** Go to the **Releases** page of this repository:
   https://github.com/umayraiman048-cmyk/Forensic-Sandbox-Engine/releases
   Under the newest release, click `MobileSandboxForensicEngine.exe` to download it.
2. **Put it in its own folder**, for example `C:\PSM_Engine_App`. The results are saved next
   to the .exe, so do not leave it in the Downloads folder.
3. **Start the emulator** and wait for the home screen.
4. **Double-click `MobileSandboxForensicEngine.exe`.**
   If Windows shows **"Windows protected your PC"**, click **More info**, then
   **Run anyway**. This warning appears because the program is not digitally signed.
   If your antivirus blocks it, allow it for this test, or ask your supervisor first.
5. **Click `Detect Installed Apps`.** The list should show the apps on the emulator.
   If it says no device was found, the emulator is not ready yet. Wait and try again.
6. **Choose the target app** from the list.
   (Need to add an app first? Use **Download APK Online...**, then
   **Sideload Local APK/APKM/XAPK...**, then **Detect Installed Apps** again.)
7. **Click `Step 1: Capture Baseline Snapshot`.** Wait for the green message. This is the
   "before" snapshot.
8. **Do something in the app on the emulator.** For example, send a chat message, or change
   a privacy setting. Do one clear action.
9. **Click `Step 2: Detect & Extract Evidence`.** Wait for the green message.
10. **Read the results:**
    - The **table** lists the evidence files that were found, with the type of each file.
    - The **bar under the table** shows the app version and the processing time.
    - The **log** at the bottom shows each step and how long it took.

If Step 2 says no evidence file was found, do an action in the app and click Step 2 again.

---

## Part 3: Find and open your results

Every run makes a new folder next to the .exe:

```
C:\PSM_Engine_App\
  MobileSandboxForensicEngine.exe
  PSM_ExtractedEvidence\
    <app name>_<date>_<time>\
      databases\ ... the copied database files
      shared_prefs\ ... the copied settings files
      the report (JSON), the manifest (text) and a zip archive
```

To read a `.db` file, use the free **DB Browser for SQLite**: https://sqlitebrowser.org/

> **Important:** if a database has companion files ending in `-wal` and `-shm`, keep all
> three files in the same folder. The newest messages can be stored in the `-wal` file.
> Open a **copy** of the files, not the originals, so the evidence is not changed.

---

## Problems and fixes

| What you see | What to do |
|---|---|
| No device found | Start the emulator and wait for the home screen, then click **Detect Installed Apps** again |
| Cannot read the sandbox, or permission denied | Your emulator image is probably "Google Play". Create a new one with **Google APIs** (Part 1, Step 4) |
| "No evidence file found" | The action did not change any stored file. Do a clear action in the app (send a message) and click **Step 2** again |
| The app is not in the list | Install it with **Sideload Local APK/APKM/XAPK...**, then click **Detect Installed Apps** |
| Install fails with a signature error | The app is already installed with a different signature. Use **Uninstall Selected App**, then install again |
| Windows or antivirus blocks the .exe | See Part 2, Step 4. The file is unsigned, so Windows is cautious |
| Step 2 is greyed out | Do Step 1 first. After every Step 2, do Step 1 again |

---

## Limits

- It compares **whole files**. It shows which file changed, not which message or row changed.
- It **does not decrypt** data. An encrypted database (for example Signal) is copied and
  shown as changed, but it cannot be read.
- It needs **root access**, so it is made for emulators.
- Apps also change some files in the background, so a few unrelated files can appear in the results.
- Checking the hash of each file again after copying is planned for a later version.

---

## For developers: run from the source code

You need Python 3.10 or newer (tick **Add python.exe to PATH** when installing) and Git.

```
git clone https://github.com/umayraiman048-cmyk/Forensic-Sandbox-Engine.git
cd Forensic-Sandbox-Engine
py -3 -m venv venv
venv\Scripts\activate
python -m pip install -r requirements.txt
```

Copy `adb.exe`, `AdbWinApi.dll` and `AdbWinUsbApi.dll` from
`%LOCALAPPDATA%\Android\Sdk\platform-tools` into this folder. They are not stored in the
repository. Then start the program:

```
python forensic_gui.py
```

### Build the .exe yourself

```
python -m pip install pyinstaller
pyinstaller --noconfirm --onefile --windowed --name MobileSandboxForensicEngine --add-binary "adb.exe;." --add-binary "AdbWinApi.dll;." --add-binary "AdbWinUsbApi.dll;." forensic_gui.py
```

The finished program is `dist\MobileSandboxForensicEngine.exe`.

### Files in this repository

| File | What it is |
|---|---|
| `forensic_core.py` | The engine: root access, snapshots, comparison, extraction, output |
| `forensic_gui.py` | The window (PyQt6) |
| `requirements.txt` | Python packages needed |
| `.gitignore` | Keeps private data, build files and ADB out of the repository |

---

## For the examiner: link to the thesis

| Thesis item | Where it is in the program |
|---|---|
| FR1: detect device, list apps | **Detect Installed Apps** |
| FR2: install, download, remove test apps | **Download APK Online...**, **Sideload Local APK/APKM/XAPK...**, **Uninstall Selected App** |
| FR3: record a snapshot (path and hash) | **Step 1: Capture Baseline Snapshot** |
| FR4: compare two snapshots | **Step 2: Detect & Extract Evidence** |
| FR5: determine evidence by file type or folder | The evidence table, each file labelled by type |
| FR6: copy files with a report and zip | The `PSM_ExtractedEvidence` folder |
| FR7: table and log with timings | The evidence table, the log, and the version and time bar |
| FR8 to FR10 | Planned for later versions (see Chapter 3, Table 3.1) |
| Objective 3: speed and completeness | Saved in each run's report |
