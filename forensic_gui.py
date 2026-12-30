import sys
import os
import time
import subprocess
import zipfile
import tempfile
import webbrowser
from PyQt6.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QHBoxLayout, QLabel, 
    QComboBox, QPushButton, QTextEdit, QTableWidget, QTableWidgetItem,
    QHeaderView, QGroupBox, QMessageBox, QFrame, QFileDialog, QInputDialog
)
from PyQt6.QtCore import Qt
from forensic_core import DifferentialForensicEngine, get_adb_path, run_command

class PSMForensicGUI(QWidget):
    def __init__(self):
        super().__init__()
        self.engine = None
        self.baseline_hashes = {}
        self.init_ui()

    def init_ui(self):
        self.setWindowTitle("Mobile App Sandbox Forensics & Evidence Determination Engine (PSM)")
        self.resize(900, 820)
        
        self.setStyleSheet("""
            QWidget {
                font-family: 'Segoe UI', Arial, sans-serif;
                font-size: 13px;
                color: #FFFFFF;
                background-color: #121212;
            }
            QGroupBox {
                font-weight: bold;
                border: 1px solid #555555;
                border-radius: 6px;
                margin-top: 10px;
                padding-top: 10px;
                color: #FFFFFF;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px;
                color: #FFFFFF;
            }
            QLabel {
                color: #FFFFFF;
                font-weight: bold;
            }
            QComboBox {
                padding: 8px;
                border: 1px solid #BDC3C7;
                border-radius: 4px;
                background-color: #FFFFFF !important;
                color: #000000 !important;
            }
            QComboBox QAbstractItemView {
                background-color: #FFFFFF !important;
                color: #000000 !important;
            }
            QPushButton {
                padding: 10px 15px;
                border-radius: 4px;
                font-weight: bold;
                color: #FFFFFF;
            }
            QTableWidget {
                border: 1px solid #BDC3C7;
                gridline-color: #ECF0F1;
                color: #000000;
                background-color: #FFFFFF;
            }
            QHeaderView::section {
                background-color: #2C3E50;
                color: #FFFFFF;
                font-weight: bold;
                padding: 4px;
            }
        """)

        main_layout = QVBoxLayout()
        main_layout.setSpacing(15)

        # 1. Target Environment & App Management Section
        input_group = QGroupBox("Target Environment & App Management")
        input_layout = QVBoxLayout()
        
        row1_layout = QHBoxLayout()
        self.pkg_label = QLabel("Package Name:")
        
        self.pkg_combo = QComboBox()
        self.pkg_combo.setEditable(True)
        self.pkg_combo.setPlaceholderText("Select or type target package name...")
        
        default_packages = [
            "com.android.chrome (Google Chrome)",
            "com.google.android.youtube (YouTube)",
            "com.whatsapp (WhatsApp Messenger)",
            "org.telegram.messenger (Telegram)"
        ]
        self.pkg_combo.addItems(default_packages)
        
        self.btn_fetch_pkgs = QPushButton("Detect Installed Apps")
        self.btn_fetch_pkgs.setStyleSheet("background-color: #8E44AD; color: #FFFFFF;")
        self.btn_fetch_pkgs.clicked.connect(self.fetch_installed_packages)

        row1_layout.addWidget(self.pkg_label)
        row1_layout.addWidget(self.pkg_combo, stretch=1)
        row1_layout.addWidget(self.btn_fetch_pkgs)
        input_layout.addLayout(row1_layout)

        row2_layout = QHBoxLayout()
        self.btn_download_apk = QPushButton("📥 Download APK Online...")
        self.btn_download_apk.setStyleSheet("background-color: #2980B9; color: #FFFFFF;")
        self.btn_download_apk.clicked.connect(self.download_apk_online)

        self.btn_install_apk = QPushButton("📲 Sideload Local APK/APKM/XAPK...")
        self.btn_install_apk.setStyleSheet("background-color: #D35400; color: #FFFFFF;")
        self.btn_install_apk.clicked.connect(self.install_apk)

        self.btn_uninstall = QPushButton("🗑️ Uninstall Selected App")
        self.btn_uninstall.setStyleSheet("background-color: #C0392B; color: #FFFFFF;")
        self.btn_uninstall.clicked.connect(self.uninstall_package)

        row2_layout.addWidget(self.btn_download_apk)
        row2_layout.addWidget(self.btn_install_apk)
        row2_layout.addWidget(self.btn_uninstall)
        input_layout.addLayout(row2_layout)

        input_group.setLayout(input_layout)
        main_layout.addWidget(input_group)

        # 2. Sequential Action Steps Section
        action_group = QGroupBox("Differential Forensic Workflow Steps")
        action_layout = QHBoxLayout()

        self.btn_baseline = QPushButton("Step 1: Capture Baseline Snapshot")
        self.btn_baseline.setStyleSheet("background-color: #2980B9; color: #FFFFFF;")
        self.btn_baseline.clicked.connect(self.take_baseline)

        self.btn_secondary = QPushButton("Step 2: Detect & Extract Evidence")
        self.btn_secondary.setStyleSheet("background-color: #27AE60; color: #FFFFFF;")
        self.btn_secondary.clicked.connect(self.take_secondary)
        self.btn_secondary.setEnabled(False)

        action_layout.addWidget(self.btn_baseline)
        action_layout.addWidget(self.btn_secondary)
        action_group.setLayout(action_layout)
        main_layout.addWidget(action_group)

        # 3. Status & Timing Banner
        self.status_banner = QLabel("Ready. Select target package, then click 'Step 1: Capture Baseline Snapshot'.")
        self.status_banner.setFrameStyle(QFrame.Shape.StyledPanel | QFrame.Shadow.Sunken)
        self.status_banner.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.status_banner.setStyleSheet("background-color: #1A252F; color: #ECF0F1; padding: 10px; font-weight: bold; border-radius: 4px;")
        main_layout.addWidget(self.status_banner)

        # 4. Extracted Evidence Table Results
        results_group = QGroupBox("Identified Forensic Evidence Artifacts")
        results_layout = QVBoxLayout()

        self.evidence_table = QTableWidget()
        self.evidence_table.setColumnCount(3)
        self.evidence_table.setHorizontalHeaderLabels(["Artifact Filename", "Artifact Category", "Sandbox Source Path"])
        self.evidence_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.evidence_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.evidence_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        results_layout.addWidget(self.evidence_table)

        # Run summary below the table: app version and processing time (filled after Step 2)
        self.run_info_label = QLabel("Application version and processing time will appear here after Step 2.")
        self.run_info_label.setWordWrap(True)
        self.run_info_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.run_info_label.setStyleSheet("background-color: #1A252F; color: #ECF0F1; padding: 8px; font-weight: bold; border-radius: 4px;")
        results_layout.addWidget(self.run_info_label)

        results_group.setLayout(results_layout)
        main_layout.addWidget(results_group)

        # 5. Activity Log Console
        log_group = QGroupBox("Terminal Execution Logs & Metrics")
        log_layout = QVBoxLayout()
        self.log_area = QTextEdit()
        self.log_area.setReadOnly(True)
        self.log_area.setMaximumHeight(110)
        self.log_area.setStyleSheet("background-color: #1E1E1E; color: #00FF66; font-family: Consolas, monospace;")
        log_layout.addWidget(self.log_area)
        log_group.setLayout(log_layout)
        main_layout.addWidget(log_group)

        self.setLayout(main_layout)

    def get_selected_package_name(self):
        raw_text = self.pkg_combo.currentText().strip()
        if " (" in raw_text:
            return raw_text.split(" (")[0].strip()
        return raw_text

    def fetch_installed_packages(self):
        self.log("[+] Fetching installed packages from connected emulator...")
        try:
            cmd = [get_adb_path(), "shell", "pm", "list", "packages", "-3"]
            result = run_command(cmd, capture_output=True, text=True)
            if result.returncode == 0 and result.stdout:
                packages = [line.replace("package:", "").strip() for line in result.stdout.splitlines() if line.strip()]
                if packages:
                    self.pkg_combo.clear()
                    self.pkg_combo.addItems(sorted(packages))
                    self.log(f"[✓] Detected {len(packages)} third-party package(s) on emulator.")
                    self.set_status(f"Found {len(packages)} installed apps.")
                    return
            
            cmd_all = [get_adb_path(), "shell", "pm", "list", "packages"]
            result_all = run_command(cmd_all, capture_output=True, text=True)
            if result_all.returncode == 0 and result_all.stdout:
                packages = [line.replace("package:", "").strip() for line in result_all.stdout.splitlines() if line.strip()]
                self.pkg_combo.clear()
                self.pkg_combo.addItems(sorted(packages))
                self.log(f"[✓] Detected {len(packages)} total package(s) on device.")
            else:
                self.log("[!] ADB call failed or no packages returned.")
                self.set_status("Could not fetch package list. Ensure ADB is connected.", is_success=False)
        except Exception as e:
            self.log(f"[X] Error fetching packages: {str(e)}")
            self.set_status("ADB Connection failed.", is_success=False)

    def download_apk_online(self):
        pkg, ok = QInputDialog.getText(self, "Download APK Online", "Enter target package name (e.g., org.telegram.messenger):")
        if not ok or not pkg.strip():
            return
        pkg = pkg.strip()
        self.log(f"\n[+] Querying public repository indices for package: {pkg}...")
        download_dir = os.path.join(os.getcwd(), "downloaded_apks")
        os.makedirs(download_dir, exist_ok=True)
        self.set_status(f"Fetching package metadata for {pkg}...")
        
        msg = QMessageBox(self)
        msg.setWindowTitle("Online APK Portal Helper")
        msg.setText(f"To source application package <b>{pkg}</b>:\n\n"
                    f"1. Your browser will open the official APK mirror search page.\n"
                    f"2. Download the package (APK, APKM, or XAPK).\n"
                    f"3. Select it from your local folder when prompted.")
        msg.setIcon(QMessageBox.Icon.Information)
        msg.setStandardButtons(QMessageBox.StandardButton.Open | QMessageBox.StandardButton.Ok)
        webbrowser.open(f"https://www.apkmirror.com/?s={pkg}")
        msg.exec()
        
        file_path, _ = QFileDialog.getOpenFileName(self, "Select Downloaded Package to Install", download_dir, "Android Packages (*.apk *.apkm *.apks *.xapk *.zip)")
        if file_path:
            self.install_apk_file(file_path)

    def install_apk(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "Select APK, APKM, or XAPK File", "", "Android Packages (*.apk *.apkm *.apks *.xapk *.zip)")
        if file_path:
            self.install_apk_file(file_path)

    def install_apk_file(self, file_path):
        self.log(f"\n[+] Processing package file: {os.path.basename(file_path)}...")
        start_time = time.time()
        try:
            if file_path.lower().endswith(('.apkm', '.apks', '.xapk', '.zip')):
                self.log("[i] Detected bundle format. Extracting contents...")
                with tempfile.TemporaryDirectory() as temp_dir:
                    with zipfile.ZipFile(file_path, 'r') as zip_ref:
                        zip_ref.extractall(temp_dir)
                    
                    all_apk_files = []
                    for root, dirs, files in os.walk(temp_dir):
                        for file in files:
                            if file.lower().endswith('.apk'):
                                all_apk_files.append(os.path.join(root, file))
                    
                    if not all_apk_files:
                        self.log("[X] Error: No valid .apk files found inside bundle container.")
                        self.set_status("Failed to parse package bundle.", is_success=False)
                        return
                    
                    # SAFER BUNDLE FILTERING: Keep base, configs, and all splits except conflicting alternate ABIs
                    filtered_apks = []
                    for apk in all_apk_files:
                        lower_name = os.path.basename(apk).lower()
                        # Exclude ARM-only splits if running an x86/x86_64 emulator, but keep all config/dpi/split files
                        if 'arm64-v8a' in lower_name or 'armeabi-v7a' in lower_name:
                            continue  # Skip ARM binaries if running x86 emulator
                        filtered_apks.append(apk)
                    
                    if not filtered_apks:
                        filtered_apks = all_apk_files

                    self.log(f"[i] Filtered to {len(filtered_apks)} compatible component(s) out of {len(all_apk_files)}.")
                    self.log("[i] Installing components via adb install-multiple...")
                    
                    cmd = [get_adb_path(), "install-multiple"] + filtered_apks
                    result = run_command(cmd, capture_output=True, text=True)
                    elapsed = time.time() - start_time

                    if "Success" in result.stdout or result.returncode == 0:
                        self.log(f"[✓] Package bundle installed successfully in {elapsed:.2f}s!")
                        self.set_status(f"Installed package bundle successfully in {elapsed:.2f}s.")
                        QMessageBox.information(self, "Installation Success", "Package bundle installed successfully onto emulator!")
                        self.fetch_installed_packages()
                    else:
                        error_msg = result.stderr.strip() if result.stderr else result.stdout.strip()
                        self.log(f"[X] Bundle install failed: {error_msg}")
                        self.set_status("Package bundle installation failed.", is_success=False)
            else:
                cmd = [get_adb_path(), "install", file_path]
                result = run_command(cmd, capture_output=True, text=True)
                elapsed = time.time() - start_time

                if "Success" in result.stdout or result.returncode == 0:
                    self.log(f"[✓] APK installed successfully in {elapsed:.2f}s!")
                    self.set_status(f"Installed APK successfully in {elapsed:.2f}s.")
                    QMessageBox.information(self, "Installation Success", "APK installed successfully onto emulator!")
                    self.fetch_installed_packages()
                else:
                    error_msg = result.stderr.strip() if result.stderr else result.stdout.strip()
                    self.log(f"[X] Install failed: {error_msg}")
                    self.set_status("APK installation failed.", is_success=False)
        except Exception as e:
            self.log(f"[X] Error during package processing: {str(e)}")
            self.set_status("Execution error.", is_success=False)

    def uninstall_package(self):
        pkg = self.get_selected_package_name()
        if not pkg:
            QMessageBox.warning(self, "No Package Selected", "Please select or enter a package name to uninstall.")
            return

        confirm = QMessageBox.question(self, "Confirm Uninstallation", f"Are you sure you want to uninstall '{pkg}' from emulator?", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if confirm != QMessageBox.StandardButton.Yes:
            return

        self.log(f"\n[+] Uninstalling package: {pkg}...")
        start_time = time.time()
        try:
            cmd = [get_adb_path(), "uninstall", pkg]
            result = run_command(cmd, capture_output=True, text=True)
            elapsed = time.time() - start_time
            if "Success" in result.stdout or result.returncode == 0:
                self.log(f"[✓] Package uninstalled successfully in {elapsed:.2f}s!")
                self.set_status(f"Uninstalled {pkg} in {elapsed:.2f}s.")
                QMessageBox.information(self, "Uninstallation Success", f"Package '{pkg}' was removed.")
                self.fetch_installed_packages()
            else:
                self.log(f"[X] Uninstall failed: {result.stdout}")
                self.set_status(f"Failed to uninstall {pkg}.", is_success=False)
        except Exception as e:
            self.log(f"[X] Error executing adb uninstall: {str(e)}")
            self.set_status("ADB execution error.", is_success=False)

    def log(self, text):
        self.log_area.append(text)

    def set_status(self, text, is_success=True):
        self.status_banner.setText(text)
        if is_success:
            self.status_banner.setStyleSheet("background-color: #145A32; color: #EAFAF1; padding: 10px; font-weight: bold; border-radius: 4px;")
        else:
            self.status_banner.setStyleSheet("background-color: #78281F; color: #FDEDEC; padding: 10px; font-weight: bold; border-radius: 4px;")

    def take_baseline(self):
        pkg = self.get_selected_package_name()
        if not pkg:
            QMessageBox.warning(self, "Missing Package Name", "Please select or enter a target package name.")
            return

        self.evidence_table.setRowCount(0)
        self.run_info_label.setText("Application version and processing time will appear here after Step 2.")
        self.engine = DifferentialForensicEngine(package_name=pkg, log=self.log)
        self.log(f"\n[+] Initializing baseline scan for: {pkg}")
        
        start_time = time.time()
        try:
            self.baseline_hashes = self.engine.capture_snapshot()
            elapsed_time = time.time() - start_time
            total_files = len(self.baseline_hashes)

            if total_files == 0:
                self.set_status(f"Package '{pkg}' not found or empty sandbox! Check application name.", is_success=False)
                self.log(f"[!] Warning: 0 files found in /data/data/{pkg}/ (Duration: {elapsed_time:.2f}s)")
                return

            self.log(f"[✓] Baseline captured successfully. Total files: {total_files} | ⏱️ Duration: {elapsed_time:.2f} seconds")
            self.set_status(f"Baseline Indexed ({total_files} files) in {elapsed_time:.2f}s. Perform an action on app, then click Step 2.")
            self.btn_secondary.setEnabled(True)
            self.pkg_combo.setEnabled(False)
        except Exception as e:
            self.log(f"[X] Error: {str(e)}")
            self.set_status("Failed to communicate with emulator. Ensure ADB root is active.", is_success=False)

    def take_secondary(self):
        self.log("\n[+] Capturing secondary post-action snapshot & extracting evidence...")
        start_time = time.time()
        try:
            secondary_hashes = self.engine.capture_snapshot()
            analysis_result = self.engine.get_differential(self.baseline_hashes, secondary_hashes)
            evidence_items = analysis_result["evidence"]
            
            self.log(f"[✓] Differential analysis completed: {len(evidence_items)} evidence files identified.")

            extracted, failed = [], []
            if evidence_items:
                extracted, failed = self.engine.extract_files(evidence_items)
            
            elapsed_time = time.time() - start_time
            timings = {"total_duration_seconds": round(elapsed_time, 2)}
            
            self.engine.write_dataset(self.baseline_hashes, secondary_hashes, analysis_result, extracted, failed, timings)
            self.populate_evidence_table(extracted)
            self.show_run_info(elapsed_time)

            if extracted:
                self.log(f"[✓] Extraction completed successfully! ⏱️ Total processing time: {elapsed_time:.2f} seconds")
                self.log(f"[📁] Output Directory: {self.engine.output_dir}")
                self.set_status(f"Success! Extracted {len(extracted)} file(s) into a unique folder. Version and time are shown below the table.")
            else:
                self.set_status("No file modifications detected. Perform an action inside the app and try Step 2 again.", is_success=False)
                self.log(f"[i] Baseline and secondary states are identical. (Scan time: {elapsed_time:.2f}s)")

            self.btn_secondary.setEnabled(False)
            self.pkg_combo.setEnabled(True)
        except Exception as e:
            self.log(f"[X] Error: {str(e)}")
            self.set_status("An error occurred during evidence extraction.", is_success=False)

    def show_run_info(self, elapsed_time):
        history = getattr(self.engine, "app_info_history", [])
        if history:
            before, after = history[0], history[-1]
            text = (f"Application version: {before.get('versionName', 'unknown')} "
                    f"(versionCode {before.get('versionCode', 'unknown')})")
            if before.get("versionCode") != after.get("versionCode"):
                text += (f"  [changed during the test to {after.get('versionName', 'unknown')} "
                         f"(versionCode {after.get('versionCode', 'unknown')})]")
        else:
            text = "Application version: unknown"
        text += f"   |   Total processing time: {elapsed_time:.2f} seconds"
        self.run_info_label.setText(text)

    def populate_evidence_table(self, extracted_items):
        self.evidence_table.setRowCount(0)
        for row_idx, item in enumerate(extracted_items):
            filename = item.get("filename", "")
            file_type = item.get("category", "")
            remote_path = item.get("path", "")

            self.evidence_table.insertRow(row_idx)
            self.evidence_table.setItem(row_idx, 0, QTableWidgetItem(filename))
            self.evidence_table.setItem(row_idx, 1, QTableWidgetItem(file_type))
            self.evidence_table.setItem(row_idx, 2, QTableWidgetItem(remote_path))

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = PSMForensicGUI()
    window.show()
    sys.exit(app.exec())