\# Automatic Data Extraction and Evidence Determination Engine from Mobile Application Sandbox for Digital Forensics



Final Year Project, Bachelor of Computer Science (Computer Systems Security),

Universiti Pertahanan Nasional Malaysia (UPNM), 2026/2027.



A desktop tool that finds evidence files inside an Android app's private sandbox

(`/data/data/<package\_name>/`) by comparing two snapshots, one taken before and one after a

user action, and copies only the changed evidence files to the computer.



\*\*Use test accounts on an Android emulator only.\*\* No real user data is included in this

repository. Output folders are excluded with `.gitignore`.



\## How it works



1\. \*\*Step 1:\*\* record a baseline snapshot (every file in the sandbox with its MD5 hash).

2\. Perform an action in the app (for example, send a chat message).

3\. \*\*Step 2:\*\* record a second snapshot and compare. New or changed files that are evidence

&#x20;  (`.db`, `.sqlite`, `.xml`, `.json`, `.log`, and the SQLite `-wal` / `-shm` companion files)

&#x20;  are copied to the computer with a report, a manifest and a zip archive.



\## Requirements



\- Windows 10 or 11

\- Python 3.10 or newer (tick \*\*Add python.exe to PATH\*\* when installing)

\- Android Studio with an emulator that uses a \*\*Google APIs\*\* system image

&#x20; (not Google Play), so ADB can run as root

\- `adb.exe`, `AdbWinApi.dll` and `AdbWinUsbApi.dll` from

&#x20; `%LOCALAPPDATA%\\Android\\Sdk\\platform-tools` (not stored in this repository)



\## Install from GitHub (Windows)



Open Command Prompt, then run:



```

git clone https://github.com/<your-username>/<your-repository>.git

cd <your-repository>

py -3 -m venv venv

venv\\Scripts\\activate

python -m pip install -r requirements.txt

```



Copy `adb.exe`, `AdbWinApi.dll` and `AdbWinUsbApi.dll` into this project folder, then:



```

python forensic\_gui.py

```



For later starts:



```

venv\\Scripts\\activate

python forensic\_gui.py

```



\## Five-minute test for the examiner



1\. Start the emulator (Google APIs image) and install a test app, for example Telegram or

&#x20;  Instagram, signed in with a test account.

2\. Start the program. Click \*\*Detect Installed Apps\*\* and select the app.

3\. Click \*\*Step 1\*\*. The log shows the number of files and the app version.

4\. In the app on the emulator, send a chat message (or change a setting).

5\. Click \*\*Step 2\*\*. The evidence table lists the changed files, and the bar under the table

&#x20;  shows the app version and the processing time.

6\. Open the output folder (`PSM\_ExtractedEvidence`, next to the program). It contains the

&#x20;  copied files, the JSON report, the manifest and a zip archive.



\## How it follows the thesis



| Thesis item | In the program |

|---|---|

| FR1 detect device and list apps | \*\*Detect Installed Apps\*\* button |

| FR2 install, download and remove test apps | \*\*Download APK Online\*\*, \*\*Sideload APK\*\*, \*\*Uninstall\*\* buttons |

| FR3 record a snapshot (path and hash) | \*\*Step 1\*\* |

| FR4 compare two snapshots | \*\*Step 2\*\*: new and modified files |

| FR5 determine evidence by file type or folder | Evidence types and folders (`databases`, `shared\_prefs`, `cache`, `no\_backup`), each file labelled by type |

| FR6 copy files with a report and zip | Output folder: evidence files, JSON report, manifest, zip |

| FR7 table and log with timings | Evidence table, execution log and the version/time bar |

| FR8 to FR10 (inside-file inspection, control snapshot, hash check after copy) | Planned for later versions |

| Fig. 4.7 and Fig. 4.8 flow charts | Step 1 and Step 2 buttons |

| Evaluation (speed, completeness) | Completeness and timings are saved in each run's report |



\## Limits (for the report)



\- Compares whole files only. It does not show which rows or keys changed inside a file.

\- It does not decrypt data. Encrypted databases (for example Signal) can be detected as

&#x20; changed and copied, but not read.

\- Needs root access, so it is designed for emulators.

\- Background changes by the app can appear as changed files (no control snapshot yet).

\- Hash verification after copying is planned for a later version.



\## Output and data



Each run is saved in its own folder inside `PSM\_ExtractedEvidence`. These folders can

contain private data, so they are never uploaded to GitHub.



\## Build the .exe (optional)



```

python -m pip install pyinstaller

pyinstaller --noconfirm --onefile --windowed --name MobileSandboxForensicEngine --add-binary "adb.exe;." --add-binary "AdbWinApi.dll;." --add-binary "AdbWinUsbApi.dll;." forensic\_gui.py

```



The program is created in the `dist` folder.

