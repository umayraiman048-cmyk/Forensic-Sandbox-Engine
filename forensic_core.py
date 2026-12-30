import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone


SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
EVIDENCE_EXTENSIONS = (".db", ".sqlite", ".sqlite3", ".xml", ".json", ".log") + SIDECAR_SUFFIXES
EVIDENCE_DIR_HINTS = ("/databases/", "/shared_prefs/", "/cache/", "/no_backup/")


def application_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def classify_artifact(path):
    lower = path.lower()
    if lower.endswith(SIDECAR_SUFFIXES):
        return "SQLite WAL / journal"
    if lower.endswith((".db", ".sqlite", ".sqlite3")):
        return "SQLite database"
    if lower.endswith(".xml"):
        return "Shared preferences / XML"
    if lower.endswith(".json"):
        return "JSON log / blob"
    if lower.endswith(".log"):
        return "Cache / log"
    if "/shared_prefs/" in lower:
        return "Shared preferences / XML"
    if "/databases/" in lower:
        return "SQLite database"
    return "Sandbox artifact"


class ForensicEngineError(RuntimeError):
    pass


class DifferentialForensicEngine:
    """Upstream ADB sandbox extractor + differential evidence determination."""

    def __init__(self, package_name, log=None):
        self.package_name = package_name.strip()
        self.log = log or (lambda _msg: None)
        self.app_dir = application_dir()
        self.adb_path = self._resolve_adb()
        self.access_mode = None
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        folder_name = f"{self.package_name}_{timestamp}"
        self.output_dir = os.path.join(self.app_dir, "extracted_evidence", folder_name)
        self.last_report = {}
        self.app_info_history = []

    def ensure_output_dir(self):
        os.makedirs(self.output_dir, exist_ok=True)
        return self.output_dir

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone

SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
EVIDENCE_EXTENSIONS = (".db", ".sqlite", ".sqlite3", ".xml", ".json", ".log") + SIDECAR_SUFFIXES
EVIDENCE_DIR_HINTS = ("/databases/", "/shared_prefs/", "/cache/", "/no_backup/")


def application_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def get_adb_path():
    meipass = getattr(sys, "_MEIPASS", "")
    candidates = [
        os.path.join(meipass, "adb.exe") if meipass else "",
        os.path.join(application_dir(), "adb.exe"),
        os.path.join(os.getcwd(), "adb.exe"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk", "platform-tools", "adb.exe"),
        os.path.join(os.environ.get("ANDROID_HOME", ""), "platform-tools", "adb.exe"),
        os.path.join(os.environ.get("ANDROID_SDK_ROOT", ""), "platform-tools", "adb.exe"),
        "adb",
    ]
    for path in candidates:
        if not path:
            continue
        if path == "adb" or os.path.isfile(path):
            return path
    raise ForensicEngineError(
        "ADB was not found. Keep adb.exe, AdbWinApi.dll and AdbWinUsbApi.dll next to the application."
    )


def run_command(cmd, timeout=180, capture_output=True, text=True):
    creationflags = 0
    if os.name == "nt":
        creationflags = subprocess.CREATE_NO_WINDOW
    return subprocess.run(
        cmd,
        capture_output=capture_output,
        text=text,
        timeout=timeout,
        creationflags=creationflags,
    )


def classify_artifact(path):
    lower = path.lower()
    if lower.endswith(SIDECAR_SUFFIXES):
        return "SQLite WAL / journal"
    if lower.endswith((".db", ".sqlite", ".sqlite3")):
        return "SQLite database"
    if lower.endswith(".xml"):
        return "Shared preferences / XML"
    if lower.endswith(".json"):
        return "JSON log / blob"
    if lower.endswith(".log"):
        return "Cache / log"
    if "/shared_prefs/" in lower:
        return "Shared preferences / XML"
    if "/databases/" in lower:
        return "SQLite database"
    return "Sandbox artifact"


class ForensicEngineError(RuntimeError):
    pass


class DifferentialForensicEngine:
    """PSM Mobile Sandbox Differential Forensic Engine Backend."""

    def __init__(self, package_name, log=None):
        self.package_name = package_name.strip()
        self.log = log or (lambda _msg: None)
        self.app_dir = application_dir()
        self.adb_path = get_adb_path()
        self.access_mode = None
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        folder_name = f"ForensicArtifacts_{self.package_name}_{timestamp}"
        self.output_dir = os.path.join(self.app_dir, "PSM_ExtractedEvidence", folder_name)
        self.last_report = {}
        self.app_info_history = []

    def ensure_output_dir(self):
        os.makedirs(self.output_dir, exist_ok=True)
        return self.output_dir

    def run_adb(self, args, timeout=180):
        cmd = [self.adb_path] + list(args)
        result = run_command(cmd, timeout=timeout)
        stdout = (result.stdout or "").strip()
        stderr = (result.stderr or "").strip()
        return stdout, stderr, result.returncode

    def shell(self, command, timeout=180):
        if self.access_mode == "su":
            wrapped = f"su 0 sh -c {json.dumps(command)}"
            return self.run_adb(["shell", wrapped], timeout=timeout)
        if self.access_mode == "run-as":
            wrapped = f"run-as {self.package_name} sh -c {json.dumps(command)}"
            return self.run_adb(["shell", wrapped], timeout=timeout)
        return self.run_adb(["shell", command], timeout=timeout)

    def connected_devices(self):
        stdout, stderr, code = self.run_adb(["devices", "-l"], timeout=30)
        if code != 0:
            raise ForensicEngineError(stderr or "Failed to query ADB devices.")
        devices = []
        for line in stdout.splitlines():
            if not line.strip() or line.startswith("List of devices"):
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                devices.append(line.strip())
        return devices

    def require_device(self):
        devices = self.connected_devices()
        if not devices:
            raise ForensicEngineError(
                "No Android emulator or test device is connected. Start an AVD or LDPlayer, then retry."
            )
        self.log(f"[✓] Connected device(s): {'; '.join(devices)}")
        return devices

    def prepare_access(self):
        self.require_device()
        self.log("[+] Requesting ADB root for sandbox access (lab emulator / rooted test device)...")
        stdout, stderr, _code = self.run_adb(["root"], timeout=30)
        if stdout:
            self.log(f"[i] adb root: {stdout}")
        time.sleep(1)
        self.run_adb(["wait-for-device"], timeout=60)

        sandbox = f"/data/data/{self.package_name}"
        self.access_mode = None
        probe, probe_err, _ = self.run_adb(["shell", f"ls {sandbox}"], timeout=30)
        combined = f"{probe}\n{probe_err}".lower()
        if "permission denied" not in combined and "no such file" not in combined:
            self.access_mode = "adb_root"
            self.log("[✓] Sandbox readable via adb root.")
            return self.access_mode

        self.log("[i] adb root could not read the sandbox. Trying su 0...")
        self.access_mode = "su"
        probe, probe_err, _ = self.shell(f"ls {sandbox}")
        combined = f"{probe}\n{probe_err}".lower()
        if "permission denied" not in combined and "not found" not in combined and "unknown id" not in combined:
            self.log("[✓] Sandbox readable via su 0.")
            return self.access_mode

        self.log("[i] su 0 unavailable. Trying run-as (debuggable lab apps only)...")
        self.access_mode = "run-as"
        probe, probe_err, _ = self.shell("ls .")
        combined = f"{probe}\n{probe_err}".lower()
        if "package not debuggable" in combined or "not found" in combined or "permission denied" in combined:
            self.access_mode = None
            raise ForensicEngineError(
                f"Cannot read {sandbox}. Use a rooted emulator (Magisk/adb root) or a debuggable app."
            )
        self.log("[✓] Sandbox readable via run-as.")
        return self.access_mode

    def _parse_md5_lines(self, output):
        snapshot = {}
        for line in output.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) != 2:
                continue
            digest, path = parts
            if len(digest) not in (32, 40, 64):
                continue
            if not path.startswith("/"):
                continue
            snapshot[path] = digest
        return snapshot

    def capture_snapshot(self):
        """Hash every regular file under /data/data/<package>/."""
        if not self.access_mode:
            self.prepare_access()

        info = self.get_app_info()
        self.app_info_history.append(info)
        self.log(f"[i] App version: {info.get('versionName', 'unknown')} "
                 f"(versionCode {info.get('versionCode', 'unknown')})")
        sandbox = f"/data/data/{self.package_name}"
        self.log(f"[+] Scanning sandbox {sandbox} ...")
        command = f"find {sandbox} -type f -exec md5sum {{}} +"
        stdout, stderr, code = self.shell(command, timeout=240)
        snapshot = self._parse_md5_lines(stdout)
        if not snapshot:
            command = f"find {sandbox} -type f"
            stdout, stderr, code = self.shell(command, timeout=180)
            for raw in stdout.splitlines():
                path = raw.strip()
                if path.startswith("/"):
                    snapshot[path] = hashlib.md5(path.encode("utf-8")).hexdigest()
            if snapshot:
                self.log("[i] md5sum unavailable; indexed file paths only.")
        if not snapshot:
            detail = stderr or stdout or "empty result"
            raise ForensicEngineError(
                f"No files found in {sandbox}. Confirm package is installed. Details: {detail[:400]}"
            )
        self.log(f"[✓] Snapshot indexed {len(snapshot)} file(s).")
        return snapshot

    def get_differential(self, baseline, secondary):
        added, modified, deleted = [], [], []
        for path, digest in secondary.items():
            if path not in baseline:
                added.append(path)
            elif baseline[path] != digest:
                modified.append(path)
        for path in baseline:
            if path not in secondary:
                deleted.append(path)

        evidence = []
        for path in added + modified:
            if self._is_evidence(path):
                change = "added" if path in added else "modified"
                evidence.append(
                    {
                        "path": path,
                        "filename": os.path.basename(path),
                        "category": classify_artifact(path),
                        "change": change,
                    }
                )
        # Databases in WAL mode (e.g. Telegram cache4.db) write new rows to the
        # -wal file first, so the main .db hash can stay the same. If a -wal file
        # changed, also flag its main database as evidence.
        known = {item["path"] for item in evidence}
        for item in list(evidence):
            path = item["path"]
            if path.lower().endswith("-wal"):
                main_db = path[: -len("-wal")]
                if main_db in secondary and main_db not in known:
                    evidence.append(
                        {
                            "path": main_db,
                            "filename": os.path.basename(main_db),
                            "category": classify_artifact(main_db),
                            "change": "modified (pending in WAL)",
                        }
                    )
                    known.add(main_db)
        return {
            "added": added,
            "modified": modified,
            "deleted": deleted,
            "evidence": evidence,
        }

    def get_app_info(self):
        """Read the installed app's version from Android (dumpsys package)."""
        info = {"package": self.package_name}
        try:
            stdout, stderr, code = self.run_adb(
                ["shell", "dumpsys", "package", self.package_name], timeout=60
            )
        except Exception as exc:  # keep the scan going even if this fails
            info["error"] = str(exc)
            return info
        if code != 0 or not stdout:
            info["error"] = (stderr or "dumpsys returned nothing")[:200]
            return info
        for key, pattern in (
            ("versionName", r"versionName=(.+)"),
            ("versionCode", r"versionCode=(\d+)"),
            ("firstInstallTime", r"firstInstallTime=(.+)"),
            ("lastUpdateTime", r"lastUpdateTime=(.+)"),
        ):
            match = re.search(pattern, stdout)
            if match:
                info[key] = match.group(1).strip()
        if "versionName" not in info:
            info["error"] = "package not found by dumpsys"
        return info

    def extract_schema(self, local_db):
        """Return {table: [{"name":..., "type":...}, ...]} for an extracted database.

        Works on a temporary COPY (db + -wal + -shm) so the evidence is never changed.
        """
        try:
            with open(local_db, "rb") as handle:
                if handle.read(16) != b"SQLite format 3\x00":
                    return {"_error": "not a plain SQLite file (encrypted or other format)"}
        except OSError as exc:
            return {"_error": str(exc)}
        tmp = tempfile.mkdtemp(prefix="psm_schema_")
        try:
            base = os.path.join(tmp, "db")
            for suffix in ("", "-wal", "-shm"):
                if os.path.isfile(local_db + suffix):
                    shutil.copy2(local_db + suffix, base + suffix)
            conn = sqlite3.connect(base)
            try:
                cur = conn.cursor()
                tables = [r[0] for r in cur.execute(
                    "select name from sqlite_master where type='table' and name not like 'sqlite_%' order by name")]
                schema = {}
                for table in tables:
                    safe = table.replace('"', '""')
                    schema[table] = [
                        {"name": row[1], "type": row[2]}
                        for row in cur.execute(f'pragma table_info("{safe}")')
                    ]
                return schema
            finally:
                conn.close()
        except sqlite3.Error as exc:
            return {"_error": f"could not read database: {exc}"}
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def collect_schemas(self, extracted):
        schemas = {}
        for item in extracted:
            local = item.get("local_path", "")
            if local.lower().endswith((".db", ".sqlite", ".sqlite3")):
                relative = os.path.relpath(local, self.output_dir).replace(os.sep, "/")
                schemas[relative] = self.extract_schema(local)
        return schemas

    def _is_evidence(self, path):
        lower = path.lower()
        if lower.endswith(EVIDENCE_EXTENSIONS):
            return True
        return any(hint in lower for hint in EVIDENCE_DIR_HINTS)

    def _local_path_for(self, remote_path):
        self.ensure_output_dir()
        prefix = f"/data/data/{self.package_name}/"
        if remote_path.startswith(prefix):
            relative = remote_path[len(prefix) :]
        else:
            relative = os.path.basename(remote_path)
        relative = relative.replace("/", os.sep).replace("\\", os.sep)
        local = os.path.join(self.output_dir, relative)
        os.makedirs(os.path.dirname(local), exist_ok=True)
        return local

    def extract_files(self, evidence_items):
        extracted = []
        failed = []
        for item in evidence_items:
            remote = item["path"] if isinstance(item, dict) else item
            local = self._local_path_for(remote)
            ok = self._pull_file(remote, local)
            if ok:
                item_out = dict(item) if isinstance(item, dict) else {"path": remote, "filename": os.path.basename(remote)}
                item_out["local_path"] = local
                item_out["size_bytes"] = os.path.getsize(local) if os.path.isfile(local) else 0
                extracted.append(item_out)
            else:
                failed.append(remote)
        return extracted, failed

    def _pull_file(self, remote, local):
        if self.access_mode in (None, "adb_root"):
            stdout, stderr, code = self.run_adb(["pull", remote, local], timeout=120)
            if code == 0 and os.path.isfile(local):
                return True
        staging = f"/sdcard/psm_stage_{int(time.time() * 1000)}_{os.path.basename(remote)}"
        self.shell(f'cp "{remote}" "{staging}"', timeout=60)
        self.shell(f'chmod 644 "{staging}"', timeout=30)
        _stdout, _stderr, code = self.run_adb(["pull", staging, local], timeout=120)
        self.run_adb(["shell", f'rm -f "{staging}"'], timeout=30)
        return code == 0 and os.path.isfile(local)

    def write_dataset(self, baseline, secondary, analysis, extracted, failed, timings):
        self.ensure_output_dir()
        app_before = self.app_info_history[0] if self.app_info_history else {}
        app_after = self.app_info_history[-1] if self.app_info_history else {}
        schemas = self.collect_schemas(extracted)
        report = {
            "project_title": "Automated Mobile App Sandbox Forensics & Evidence Determination Engine",
            "package_name": self.package_name,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "access_mode": self.access_mode,
            "app_info": app_before,
            "app_info_after": app_after,
            "version_changed_during_test": (
                app_before.get("versionCode") != app_after.get("versionCode")
            ),
            "sandbox_path": f"/data/data/{self.package_name}/",
            "output_dir": self.output_dir,
            "metrics": {
                "baseline_files": len(baseline),
                "secondary_files": len(secondary),
                "added_files": len(analysis["added"]),
                "modified_files": len(analysis["modified"]),
                "deleted_files": len(analysis["deleted"]),
                "evidence_determined": len(analysis["evidence"]),
                "extracted_ok": len(extracted),
                "extract_failed": len(failed),
                "completeness_pct": round(
                    (len(extracted) / len(analysis["evidence"]) * 100) if analysis["evidence"] else 100.0,
                    2,
                ),
                "timings_seconds": timings,
            },
            "evidence": extracted,
            "failed_paths": failed,
            "schemas": schemas,
        }
        report_path = os.path.join(self.output_dir, "psm_forensic_report.json")
        with open(report_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)

        manifest_path = os.path.join(self.output_dir, "psm_evidence_manifest.txt")
        with open(manifest_path, "w", encoding="utf-8") as handle:
            handle.write(f"=== PSM Mobile Sandbox Forensic Investigation Report ===\n")
            handle.write(f"Target Package: {self.package_name}\n")
            handle.write(f"App version: {app_before.get('versionName', 'unknown')} "
                         f"(versionCode {app_before.get('versionCode', 'unknown')}, "
                         f"last updated {app_before.get('lastUpdateTime', 'unknown')})\n")
            if report["version_changed_during_test"]:
                handle.write("WARNING: app version changed between baseline and post-action snapshot.\n")
            handle.write(f"Baseline files indexed: {len(baseline)}\n")
            handle.write(f"Post-action files indexed: {len(secondary)}\n\n")
            handle.write("\nDatabase schemas captured:\n")
            for db_name, tables in schemas.items():
                if "_error" in tables:
                    handle.write(f"- {db_name}: {tables['_error']}\n")
                else:
                    handle.write(f"- {db_name}: {len(tables)} tables\n")
            handle.write("\nExtracted Forensic Evidence Artifacts:\n")
            for item in extracted:
                handle.write(f"- [{item.get('change')}] {item.get('category')}: {item.get('path')}\n")

        zip_path = os.path.join(os.path.dirname(self.output_dir), os.path.basename(self.output_dir) + ".zip")
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
            for root, _dirs, files in os.walk(self.output_dir):
                for name in files:
                    full = os.path.join(root, name)
                    archive.write(full, os.path.relpath(full, self.output_dir))
        report["zip_path"] = zip_path
        report["report_path"] = report_path
        self.last_report = report
        return report