import os
import sys
import time
from datetime import datetime
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, 
                               QPushButton, QTextEdit, QGroupBox, QProgressBar,
                               QFileDialog, QMessageBox, QTableWidget, QTableWidgetItem,
                               QHeaderView, QSplitter, QTabWidget, QFrame, QScrollArea)
from PySide6.QtCore import Qt, Signal, QThread, QTimer
from PySide6.QtGui import QDragEnterEvent, QDropEvent, QPixmap, QIcon

from gui.gui_utils import (RiskScoreWidget, ScanResultCard, RiskFactorCard, 
                          IOCWidget, FileSelectorWidget, LoadingWidget, SandboxCard)


class FileScanWorker(QThread):
    progress_updated = Signal(str, float)
    result_ready = Signal(dict)
    error_occurred = Signal(str)
    
    def __init__(self, file_path, scan_options=None):
        super().__init__()
        self.file_path = file_path
        self.scan_options = scan_options or {}
        self.should_stop = False
    
    def run(self):
        try:
            self.progress_updated.emit("Initializing file analysis...", 0.0)
            sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
            from megatron import analyze_target
            
            self.progress_updated.emit("Analyzing file structure...", 20.0)
            time.sleep(0.3)
            
            self.progress_updated.emit("Running detection engines...", 40.0)
            time.sleep(0.3)
            
            self.progress_updated.emit("Checking file signatures...", 60.0)
            result = analyze_target("attachment", self.file_path)
            
            if self.should_stop:
                return
                
            self.progress_updated.emit("Analyzing results...", 80.0)
            time.sleep(0.2)
            
            self.progress_updated.emit("Finalizing analysis...", 95.0)
            
            # Add file metadata to result
            result["file_path"] = self.file_path
            result["file_name"] = os.path.basename(self.file_path)
            result["file_size"] = os.path.getsize(self.file_path)
            result["file_type"] = self.get_file_type(self.file_path)
            result["scan_time"] = datetime.now().isoformat()
            result["scan_type"] = "file"
            
            self.progress_updated.emit("Analysis completed", 100.0)
            self.result_ready.emit(result)
            
        except Exception as e:
            self.error_occurred.emit(f"Unexpected error: {str(e)}")
    
    def get_file_type(self, file_path):
        ext = os.path.splitext(file_path)[1].lower()
        file_types = {
            '.exe': 'Executable',
            '.dll': 'Dynamic Library',
            '.pdf': 'PDF Document',
            '.doc': 'Word Document',
            '.docx': 'Word Document',
            '.xls': 'Excel Spreadsheet',
            '.xlsx': 'Excel Spreadsheet',
            '.ppt': 'PowerPoint Presentation',
            '.pptx': 'PowerPoint Presentation',
            '.zip': 'ZIP Archive',
            '.rar': 'RAR Archive',
            '.7z': '7-Zip Archive',
            '.tar': 'TAR Archive',
            '.gz': 'GZIP Archive',
            '.js': 'JavaScript File',
            '.vbs': 'VBScript File',
            '.bat': 'Batch File',
            '.cmd': 'Command Script',
            '.ps1': 'PowerShell Script',
            '.jar': 'Java Archive',
            '.apk': 'Android Package',
            '.dmg': 'macOS Disk Image',
            '.iso': 'Disk Image',
            '.img': 'Disk Image'
        }
        return file_types.get(ext, f'{ext.upper()} File')


class FileScanView(QWidget):
    scan_completed = Signal(dict)
    status_message = Signal(str)
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.current_scan_worker = None
        self.selected_file = None
        self.scan_options = {}
        self.setup_ui()
        self.setup_connections()
        self.setAcceptDrops(True)
    
    def setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(24)
        layout.setContentsMargins(28, 24, 28, 24)
        
        # Header
        header_label = QLabel("File Scan")
        header_label.setObjectName("view-header")
        layout.addWidget(header_label)
        
        # File selection section
        selection_group = QGroupBox("Select File")
        selection_layout = QVBoxLayout(selection_group)
        
        self.file_selector = FileSelectorWidget(
            drop_text="Drag & drop a file here or click to browse",
            dialog_title="Select a File to Scan",
            file_filters="All Files (*.*)"
        )
        selection_layout.addWidget(self.file_selector)
        
        # File info
        self.file_info_label = QLabel("No file selected")
        self.file_info_label.setObjectName("file-info")
        selection_layout.addWidget(self.file_info_label)
        
        layout.addWidget(selection_group)
        
        # Scan options
        options_group = QGroupBox("Scan Options")
        options_layout = QVBoxLayout(options_group)
        
        # Add scan options checkboxes
        options_grid = QHBoxLayout()
        self.deep_scan_checkbox = self.create_option_checkbox("Deep Analysis", True)
        self.hash_verification_checkbox = self.create_option_checkbox("Hash Verification", True)
        self.yara_rules_checkbox = self.create_option_checkbox("YARA Rules", True)
        self.heuristic_checkbox = self.create_option_checkbox("Heuristic Analysis", True)
        
        options_grid.addWidget(self.deep_scan_checkbox)
        options_grid.addWidget(self.hash_verification_checkbox)
        options_grid.addWidget(self.yara_rules_checkbox)
        options_grid.addWidget(self.heuristic_checkbox)
        options_grid.addStretch()
        
        options_layout.addLayout(options_grid)
        layout.addWidget(options_group)
        
        # Scan button
        self.scan_button = QPushButton("Scan File")
        self.scan_button.setObjectName("primary-button")
        self.scan_button.setMinimumHeight(40)
        layout.addWidget(self.scan_button)
        
        # Progress section
        self.progress_group = QGroupBox("Scan Progress")
        self.progress_group.setVisible(False)
        progress_layout = QVBoxLayout(self.progress_group)
        
        self.progress_label = QLabel("Initializing...")
        progress_layout.addWidget(self.progress_label)
        
        self.progress_bar = QProgressBar()
        self.progress_bar.setTextVisible(True)
        progress_layout.addWidget(self.progress_bar)
        
        self.loading_widget = LoadingWidget()
        progress_layout.addWidget(self.loading_widget)
        
        # Stop button
        button_layout = QHBoxLayout()
        button_layout.addStretch()
        self.stop_button = QPushButton("Stop Scan")
        self.stop_button.setObjectName("danger-button")
        button_layout.addWidget(self.stop_button)
        progress_layout.addLayout(button_layout)
        
        layout.addWidget(self.progress_group)
        
        # Results section - SCROLLABLE
        self.results_group = QGroupBox("Scan Results")
        self.results_group.setObjectName("file-scan-results-group")
        self.results_group.setVisible(False)
        self.results_group.setMinimumHeight(600)  # Increased from 400 to provide better vertical space
        results_layout = QVBoxLayout(self.results_group)
        results_layout.setSpacing(12)
        results_layout.setContentsMargins(0, 0, 0, 0)
        
        # Splitter for results - with adjusted proportions
        splitter = QSplitter(Qt.Vertical)
        
        # Top section - main results
        top_widget = QWidget()
        top_layout = QVBoxLayout(top_widget)
        top_layout.setSpacing(12)
        top_layout.setContentsMargins(0, 0, 0, 0)
        
        # Risk score and verdict
        self.risk_score_widget = RiskScoreWidget()
        top_layout.addWidget(self.risk_score_widget)
        
        # Main result card
        self.result_card = ScanResultCard()
        top_layout.addWidget(self.result_card)
        
        splitter.addWidget(top_widget)
        
        # Bottom section - details
        bottom_widget = QWidget()
        bottom_layout = QVBoxLayout(bottom_widget)
        bottom_layout.setSpacing(12)
        bottom_layout.setContentsMargins(0, 0, 0, 0)
        
        # Tab widget for detailed results
        self.details_tabs = QTabWidget()
        
        # Risk factors tab
        self.risk_factors_widget = RiskFactorCard()
        self.details_tabs.addTab(self.risk_factors_widget, "Risk Factors")
        
        # IOCs tab
        self.iocs_widget = IOCWidget()
        self.details_tabs.addTab(self.iocs_widget, "Indicators of Compromise")
        
        # Sandbox tab
        self.sandbox_widget = SandboxCard("Static Sandbox Findings")
        self.details_tabs.addTab(self.sandbox_widget, "Sandbox")
        
        # File info tab
        self.file_info_tab = self.create_file_info_tab()
        self.details_tabs.addTab(self.file_info_tab, "File Information")
        
        # Raw results tab
        self.raw_results_text = QTextEdit()
        self.raw_results_text.setReadOnly(True)
        self.raw_results_text.setFontFamily("monospace")
        self.details_tabs.addTab(self.raw_results_text, "Raw Results")
        
        bottom_layout.addWidget(self.details_tabs, 1)  # Give tabs flex space
        
        # Action buttons
        action_layout = QHBoxLayout()
        action_layout.setSpacing(8)
        action_layout.addStretch()
        
        self.save_report_button = QPushButton("Save Report")
        self.save_report_button.setObjectName("secondary-button")
        self.save_report_button.setMinimumHeight(36)
        action_layout.addWidget(self.save_report_button)
        
        self.export_json_button = QPushButton("Export JSON")
        self.export_json_button.setObjectName("secondary-button")
        self.export_json_button.setMinimumHeight(36)
        action_layout.addWidget(self.export_json_button)
        
        self.view_details_button = QPushButton("View Details")
        self.view_details_button.setObjectName("secondary-button")
        self.view_details_button.setMinimumHeight(36)
        action_layout.addWidget(self.view_details_button)
        
        self.new_scan_button = QPushButton("New Scan")
        self.new_scan_button.setObjectName("primary-button")
        self.new_scan_button.setMinimumHeight(36)
        action_layout.addWidget(self.new_scan_button)
        
        bottom_layout.addLayout(action_layout)
        
        splitter.addWidget(bottom_widget)
        # Adjust splitter proportions - give more space to the details section
        splitter.setCollapsible(0, False)
        splitter.setCollapsible(1, False)
        splitter.setSizes([250, 350])
        
        results_layout.addWidget(splitter)
        
        # Wrap results in scroll area
        scroll_area = QScrollArea()
        scroll_area.setWidget(self.results_group)
        scroll_area.setWidgetResizable(True)
        scroll_area.setObjectName("file-scan-scroll-area")
        scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        scroll_area.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        
        layout.addWidget(scroll_area, 1)  # Give scroll area flex growth
        
        layout.addStretch()
    
    def create_option_checkbox(self, text, checked=False):
        checkbox = QPushButton(text)
        checkbox.setCheckable(True)
        checkbox.setChecked(checked)
        checkbox.setObjectName("option-checkbox")
        return checkbox
    
    def create_file_info_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        self.file_info_table = QTableWidget()
        self.file_info_table.setColumnCount(2)
        self.file_info_table.setHorizontalHeaderLabels(["Property", "Value"])
        self.file_info_table.horizontalHeader().setStretchLastSection(True)
        self.file_info_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.file_info_table.setSelectionBehavior(QTableWidget.SelectRows)
        
        layout.addWidget(self.file_info_table)
        return widget
    
    def setup_connections(self):
        self.file_selector.file_selected.connect(self.set_file)
        self.scan_button.clicked.connect(self.start_scan)
        self.stop_button.clicked.connect(self.stop_scan)
        self.save_report_button.clicked.connect(self.save_report)
        self.export_json_button.clicked.connect(self.export_json)
        self.view_details_button.clicked.connect(self.show_details_dialog)
        self.new_scan_button.clicked.connect(self.reset_scan)
    
    def dragEnterEvent(self, event: QDragEnterEvent):
        if event.mimeData().hasUrls():
            for url in event.mimeData().urls():
                if url.isLocalFile():
                    path = url.toLocalFile()
                    if os.path.isfile(path):
                        event.acceptProposedAction()
                        return
    
    def dropEvent(self, event: QDropEvent):
        for url in event.mimeData().urls():
            path = url.toLocalFile()
            if os.path.isfile(path):
                self.set_file(path)
                event.acceptProposedAction()
                break
    
    def set_file(self, file_path):
        self.selected_file = file_path
        file_name = os.path.basename(file_path)
        file_size = os.path.getsize(file_path)
        file_type = self.get_file_type(file_path)
        
        size_str = self.format_file_size(file_size)
        self.file_info_label.setText(f"Selected: {file_name} ({size_str}) - {file_type}")
        if getattr(self.file_selector, "selected_path", None) != file_path:
            self.file_selector.set_selected_path(file_path)
    
    def get_file_type(self, file_path):
        ext = os.path.splitext(file_path)[1].lower()
        file_types = {
            '.exe': 'Executable',
            '.dll': 'Dynamic Library',
            '.pdf': 'PDF Document',
            '.doc': 'Word Document',
            '.docx': 'Word Document',
            '.xls': 'Excel Spreadsheet',
            '.xlsx': 'Excel Spreadsheet',
            '.ppt': 'PowerPoint Presentation',
            '.pptx': 'PowerPoint Presentation',
            '.zip': 'ZIP Archive',
            '.rar': 'RAR Archive',
            '.7z': '7-Zip Archive',
            '.tar': 'TAR Archive',
            '.gz': 'GZIP Archive',
            '.js': 'JavaScript File',
            '.vbs': 'VBScript File',
            '.bat': 'Batch File',
            '.cmd': 'Command Script',
            '.ps1': 'PowerShell Script',
            '.jar': 'Java Archive',
            '.apk': 'Android Package',
            '.dmg': 'macOS Disk Image',
            '.iso': 'Disk Image',
            '.img': 'Disk Image'
        }
        return file_types.get(ext, f'{ext.upper()} File')
    
    def format_file_size(self, size_bytes):
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.1f} TB"
    
    def start_scan(self):
        if not self.selected_file:
            QMessageBox.warning(self, "No File Selected", "Please select a file to scan.")
            return
        
        # Collect scan options
        self.scan_options = {
            'deep_scan': self.deep_scan_checkbox.isChecked(),
            'hash_verification': self.hash_verification_checkbox.isChecked(),
            'yara_rules': self.yara_rules_checkbox.isChecked(),
            'heuristic_analysis': self.heuristic_checkbox.isChecked()
        }
        
        # Reset UI
        self.progress_group.setVisible(True)
        self.results_group.setVisible(False)
        self.scan_button.setEnabled(False)
        self.file_selector.setEnabled(False)
        
        # Start worker thread
        self.current_scan_worker = FileScanWorker(self.selected_file, self.scan_options)
        self.current_scan_worker.progress_updated.connect(self.update_progress)
        self.current_scan_worker.result_ready.connect(self.handle_scan_result)
        self.current_scan_worker.error_occurred.connect(self.scan_error)
        self.current_scan_worker.start()
    
    def update_progress(self, message, progress):
        self.progress_label.setText(message)
        self.progress_bar.setValue(int(progress))
        if hasattr(self.loading_widget, "set_text"):
            self.loading_widget.set_text(message)
    
    def handle_scan_result(self, result):
        self.progress_group.setVisible(False)
        self.results_group.setVisible(True)
        self.scan_button.setEnabled(True)
        self.file_selector.setEnabled(True)
        
        # Update risk score and verdict
        risk_score = result.get('score', 0.0)
        verdict = result.get('verdict', 'UNKNOWN')
        # Display risk score using widget API
        if hasattr(self.risk_score_widget, "set_risk_score"):
            self.risk_score_widget.set_risk_score(risk_score)
        
        # Update main result card
        self.result_card.set_result(result)
        
        # Update risk factors
        risk_factors = result.get('risk_factors', [])
        self.risk_factors_widget.set_factors(risk_factors)
        
        # Update IOCs
        iocs = result.get('iocs', [])
        self.iocs_widget.set_iocs(iocs)
        
        # Update sandbox findings
        sb = {}
        if "static_sandbox" in result:
            sb = {"static_sandbox": result.get("static_sandbox")}
        self.sandbox_widget.set_data(sb)
        
        # Update file info table
        self.update_file_info_table(result)
        
        # Update raw results
        import json
        self.raw_results_text.setPlainText(json.dumps(result, indent=2, default=str))
        self.last_result = result
        
        # Emit signal
        try:
            self.scan_completed.emit(result)
        except Exception:
            pass
    
    def update_file_info_table(self, result):
        self.file_info_table.setRowCount(0)
        
        file_info = [
            ("File Name", result.get('file_name', 'Unknown')),
            ("File Path", result.get('file_path', 'Unknown')),
            ("File Size", self.format_file_size(result.get('file_size', 0))),
            ("File Type", result.get('file_type', 'Unknown')),
            ("Scan Time", result.get('scan_time', 'Unknown')),
            ("Risk Score", f"{result.get('score', 0):.2f}"),
            ("Verdict", result.get('verdict', 'Unknown')),
            ("Detection Engines", str(len(result.get('detection_engines', [])))),
            ("Risk Factors", str(len(result.get('risk_factors', [])))),
            ("IOCs Found", str(len(result.get('iocs', [])))),
            ("MITRE ATT&CK IDs", ', '.join(result.get('mitre', [])) or 'None')
        ]
        
        for property_name, value in file_info:
            row = self.file_info_table.rowCount()
            self.file_info_table.insertRow(row)
            self.file_info_table.setItem(row, 0, QTableWidgetItem(property_name))
            self.file_info_table.setItem(row, 1, QTableWidgetItem(str(value)))
    
    def scan_error(self, error_message):
        self.progress_group.setVisible(False)
        self.scan_button.setEnabled(True)
        self.file_selector.setEnabled(True)
        
        QMessageBox.critical(self, "Scan Error", f"An error occurred during scanning:\n{error_message}")
    
    def stop_scan(self):
        if self.current_scan_worker and self.current_scan_worker.isRunning():
            self.current_scan_worker.should_stop = True
            self.current_scan_worker.quit()
            self.current_scan_worker.wait()
            
            self.progress_group.setVisible(False)
            self.scan_button.setEnabled(True)
            self.file_selector.setEnabled(True)
            
            QMessageBox.information(self, "Scan Stopped", "The scan has been stopped.")
    
    def save_report(self):
        try:
            if not hasattr(self, 'last_result') or not self.last_result:
                QMessageBox.warning(self, "No Results", "No scan results to save.")
                return
            from megatron_utils import generate_report, compute_summary
            results = [self.last_result]
            summary = compute_summary(results)
            report_path = generate_report(results, summary=summary)
            QMessageBox.information(self, "Report Saved", f"Report saved to:\n{report_path}")
        except Exception as e:
            QMessageBox.critical(self, "Report Error", f"Failed to save report:\n{str(e)}")
    
    def export_json(self):
        if not hasattr(self, 'last_result') or not self.last_result:
            QMessageBox.warning(self, "No Results", "No scan results to export.")
            return
        
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Export JSON", "", "JSON Files (*.json)"
        )
        
        if file_path:
            try:
                import json
                with open(file_path, 'w') as f:
                    json.dump(self.last_result, f, indent=2, default=str)
                QMessageBox.information(self, "Export Complete", "Results exported successfully.")
            except Exception as e:
                QMessageBox.critical(self, "Export Error", f"Failed to export results:\n{str(e)}")
    
    def show_details_dialog(self):
        if not hasattr(self, 'last_result') or not self.last_result:
            QMessageBox.warning(self, "No Results", "Run a scan to view details.")
            return
        try:
            from gui.gui_utils import ScanResultDialog
            dialog = ScanResultDialog(self.last_result, self)
            dialog.exec()
        except Exception as e:
            QMessageBox.critical(self, "Dialog Error", f"Failed to open details dialog:\n{str(e)}")
    
    def reset_scan(self):
        self.selected_file = None
        self.file_selector.clear_selection()
        self.file_info_label.setText("No file selected")
        self.progress_group.setVisible(False)
        self.results_group.setVisible(False)
        self.scan_button.setEnabled(True)
        self.file_selector.setEnabled(True)
        
        # Reset scan options
        self.deep_scan_checkbox.setChecked(True)
        self.hash_verification_checkbox.setChecked(True)
        self.yara_rules_checkbox.setChecked(True)
        self.heuristic_checkbox.setChecked(True)
    
    def showEvent(self, event):
        super().showEvent(event)
        QTimer.singleShot(100, lambda: self.file_selector.browse_button.setFocus())
