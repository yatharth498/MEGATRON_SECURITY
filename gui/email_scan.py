"""
MEGATRON GUI - Email Scan Module
Email analysis interface with attachment scanning
"""

from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QFrame,
                                QLabel, QPushButton, QTextEdit, QLineEdit,
                                QScrollArea, QGroupBox, QSpacerItem, QSizePolicy,
                                QFileDialog, QListWidget, QListWidgetItem)
from PySide6.QtCore import Qt, Signal, QThread, QTimer, QPropertyAnimation
from PySide6.QtGui import QFont, QIcon, QDropEvent, QDragEnterEvent, QDragMoveEvent
import os
import sys
import time
import json
from datetime import datetime

from gui.gui_utils import (ScanResultCard, RiskFactorCard, IOCWidget,
                          LoadingWidget, StatusWidget, show_error_dialog,
                          show_info_dialog, show_warning_dialog, FileSelectorWidget,
                          get_risk_color, get_risk_text, SandboxCard, ScanResultDialog,
                          AttachmentsTableWidget)


class EmailScanWorker(QThread):
    """Worker thread for email scanning"""
    
    progress_updated = Signal(str, float)  # message, progress
    result_ready = Signal(dict)  # scan result
    error_occurred = Signal(str)  # error message
    
    def __init__(self, email_path, scan_attachments=True):
        super().__init__()
        self.email_path = email_path
        self.scan_attachments = scan_attachments
        self.should_stop = False
    
    def run(self):
        """Perform email scan in background"""
        try:
            self.progress_updated.emit("Initializing email analysis...", 0.0)
            
            # Import MEGATRON modules
            sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
            
            try:
                from megatron import analyze_target
            except ImportError:
                self.error_occurred.emit("MEGATRON utilities not found")
                return
            
            if self.should_stop:
                return
            
            self.progress_updated.emit("Parsing email structure...", 20.0)
            time.sleep(0.3)
            
            if self.should_stop:
                return
            
            self.progress_updated.emit("Analyzing headers and content...", 40.0)
            time.sleep(0.3)
            
            if self.should_stop:
                return
            
            self.progress_updated.emit("Running detection engines...", 60.0)
            
            # Perform actual scan
            start_time = time.time()
            
            try:
                result = analyze_target("email", self.email_path)
            except Exception as e:
                self.error_occurred.emit(f"Email scan failed: {str(e)}")
                return
            
            if self.should_stop:
                return
            
            # Scan attachments if enabled
            attachments_result = None
            if self.scan_attachments and result.get("has_attachments", False):
                self.progress_updated.emit("Scanning attachments...", 75.0)
                
                try:
                    attachments_result = self.scan_attachments(result.get("attachments", []))
                    result["attachments_analysis"] = attachments_result
                except Exception as e:
                    result["attachments_analysis"] = {"error": str(e)}
            
            duration = time.time() - start_time
            
            self.progress_updated.emit("Finalizing results...", 90.0)
            
            # Add metadata
            result["target"] = self.email_path
            result["scan_type"] = "email"
            result["scan_time"] = datetime.now().isoformat()
            result["duration"] = duration
            result["status"] = "completed"
            
            self.progress_updated.emit("Analysis completed", 100.0)
            self.result_ready.emit(result)
            
        except Exception as e:
            self.error_occurred.emit(f"Unexpected error: {str(e)}")
    
    def scan_attachments(self, attachments):
        """Scan email attachments"""
        from megatron import analyze_target
        
        results = []
        
        for attachment in attachments:
            if self.should_stop:
                break
            
            try:
                attachment_result = analyze_target("attachment", attachment)
                results.append({
                    "filename": os.path.basename(attachment),
                    "path": attachment,
                    "result": attachment_result
                })
            except Exception as e:
                results.append({
                    "filename": os.path.basename(attachment),
                    "path": attachment,
                    "error": str(e)
                })
        
        return results
    
    def stop(self):
        """Stop the scan"""
        self.should_stop = True


class EmailScanView(QWidget):
    """Email scanning view for MEGATRON GUI"""
    
    scan_completed = Signal(dict)  # scan result
    status_message = Signal(str)
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.current_scan_worker = None
        self.selected_files = []
        self.setup_ui()
        self.setup_connections()
    
    def setup_ui(self):
        """Initialize the email scan UI"""
        # Main layout
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(28, 24, 28, 24)
        main_layout.setSpacing(24)
        
        # Header section
        self.create_header(main_layout)
        
        # Content area with scroll
        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll_area.setObjectName("email-scan-scroll")
        
        scroll_widget = QWidget()
        scroll_layout = QVBoxLayout(scroll_widget)
        scroll_layout.setContentsMargins(0, 0, 0, 0)
        scroll_layout.setSpacing(20)
        
        # Input section
        self.create_input_section(scroll_layout)
        
        # Results section
        self.create_results_section(scroll_layout)
        
        # Add spacer
        scroll_layout.addSpacerItem(QSpacerItem(20, 40, QSizePolicy.Minimum, QSizePolicy.Expanding))
        
        scroll_area.setWidget(scroll_widget)
        main_layout.addWidget(scroll_area)
        
        # Enable drag and drop
        self.setAcceptDrops(True)
    
    def create_header(self, layout):
        """Create header section"""
        header_widget = QWidget()
        header_widget.setObjectName("email-scan-header")
        header_layout = QHBoxLayout(header_widget)
        header_layout.setContentsMargins(0, 0, 0, 0)
        
        # Title and description
        title_desc_widget = QWidget()
        title_desc_layout = QVBoxLayout(title_desc_widget)
        title_desc_layout.setContentsMargins(0, 0, 0, 0)
        
        title_label = QLabel("Email Scan")
        title_label.setObjectName("email-scan-title")
        title_font = QFont()
        title_font.setPointSize(24)
        title_font.setBold(True)
        title_label.setFont(title_font)
        title_desc_layout.addWidget(title_label)
        
        desc_label = QLabel("Analyze email files (.eml, .msg) for phishing and malicious content")
        desc_label.setObjectName("email-scan-desc")
        desc_font = QFont()
        desc_font.setPointSize(12)
        desc_label.setFont(desc_font)
        title_desc_layout.addWidget(desc_label)
        
        header_layout.addWidget(title_desc_widget)
        header_layout.addStretch()
        
        # Status indicator
        self.status_widget = StatusWidget()
        header_layout.addWidget(self.status_widget)
        
        layout.addWidget(header_widget)
    
    def create_input_section(self, layout):
        """Create input section"""
        input_group = QGroupBox("Email Input")
        input_group.setObjectName("email-input-group")
        input_layout = QVBoxLayout(input_group)
        input_layout.setSpacing(15)
        
        # File selection widget
        self.file_selector = FileSelectorWidget(mode="files")
        self.file_selector.file_selected.connect(self.on_files_selected)
        input_layout.addWidget(self.file_selector)
        
        # Selected files list
        self.files_list = QListWidget()
        self.files_list.setObjectName("email-files-list")
        self.files_list.setMaximumHeight(150)
        self.files_list.setSelectionMode(QListWidget.SingleSelection)
        input_layout.addWidget(self.files_list)
        
        # Options
        options_widget = QWidget()
        options_layout = QVBoxLayout(options_widget)
        options_layout.setContentsMargins(0, 0, 0, 0)
        
        # Scan attachments option
        self.scan_attachments_checkbox = QPushButton("📎 Scan Attachments")
        self.scan_attachments_checkbox.setObjectName("toggle-button")
        self.scan_attachments_checkbox.setCheckable(True)
        self.scan_attachments_checkbox.setChecked(True)
        options_layout.addWidget(self.scan_attachments_checkbox)
        
        # Scan button
        scan_button_widget = QWidget()
        scan_button_layout = QHBoxLayout(scan_button_widget)
        scan_button_layout.setContentsMargins(0, 0, 0, 0)
        
        self.scan_button = QPushButton("🔍 Analyze Emails")
        self.scan_button.setObjectName("primary-button")
        self.scan_button.setMinimumHeight(40)
        self.scan_button.setMinimumWidth(150)
        self.scan_button.clicked.connect(self.start_scan)
        scan_button_layout.addWidget(self.scan_button)
        
        scan_button_layout.addStretch()
        
        # Remove file button
        self.remove_file_button = QPushButton("🗑 Remove Selected")
        self.remove_file_button.setObjectName("danger-button")
        self.remove_file_button.clicked.connect(self.remove_selected_file)
        self.remove_file_button.setEnabled(False)
        scan_button_layout.addWidget(self.remove_file_button)
        
        options_layout.addWidget(scan_button_widget)
        
        input_layout.addWidget(options_widget)
        
        layout.addWidget(input_group)
    
    def create_results_section(self, layout):
        """Create results section"""
        results_group = QGroupBox("Analysis Results")
        results_group.setObjectName("email-results-group")
        results_layout = QVBoxLayout(results_group)
        results_layout.setSpacing(15)
        
        # Progress section
        self.progress_widget = QWidget()
        self.progress_widget.setObjectName("progress-widget")
        self.progress_widget.hide()
        
        progress_layout = QVBoxLayout(self.progress_widget)
        progress_layout.setContentsMargins(0, 0, 0, 0)
        
        self.progress_label = QLabel("Initializing analysis...")
        self.progress_label.setObjectName("progress-label")
        progress_layout.addWidget(self.progress_label)
        
        # Loading widget
        self.loading_widget = LoadingWidget()
        progress_layout.addWidget(self.loading_widget)
        
        # Stop button
        self.stop_button = QPushButton("⏹ Stop Analysis")
        self.stop_button.setObjectName("danger-button")
        self.stop_button.clicked.connect(self.stop_scan)
        progress_layout.addWidget(self.stop_button)
        
        results_layout.addWidget(self.progress_widget)
        
        # Results container
        self.results_container = QWidget()
        self.results_container.setObjectName("results-container")
        self.results_container.hide()
        
        results_container_layout = QVBoxLayout(self.results_container)
        results_container_layout.setContentsMargins(0, 0, 0, 0)
        results_container_layout.setSpacing(15)
        
        # Scan result card
        self.result_card = ScanResultCard()
        results_container_layout.addWidget(self.result_card)
        
        # Risk factors card
        self.risk_factors_card = RiskFactorCard("Detected Risk Factors")
        results_container_layout.addWidget(self.risk_factors_card)
        
        # IOCs card
        self.iocs_card = IOCWidget("Extracted Indicators")
        results_container_layout.addWidget(self.iocs_card)
        
        # Sandbox card (for email body)
        self.sandbox_card = SandboxCard("Sandbox Findings (Body)")
        results_container_layout.addWidget(self.sandbox_card)

        # Attachments analysis
        self.attachments_group = QGroupBox("Attachments Analysis")
        self.attachments_group.setObjectName("attachments-group")
        self.attachments_group.hide()
        
        attachments_layout = QVBoxLayout(self.attachments_group)
        self.attachments_table = AttachmentsTableWidget()
        self.attachments_table.setMaximumHeight(200)
        attachments_layout.addWidget(self.attachments_table)
        
        results_container_layout.addWidget(self.attachments_group)
        
        # Raw results
        raw_results_group = QGroupBox("Raw Analysis Results")
        raw_results_group.setObjectName("raw-results-group")
        raw_results_layout = QVBoxLayout(raw_results_group)
        
        self.raw_results_text = QTextEdit()
        self.raw_results_text.setObjectName("raw-results-text")
        self.raw_results_text.setReadOnly(True)
        self.raw_results_text.setMaximumHeight(200)
        self.raw_results_text.setFont(QFont("Consolas", 10))
        raw_results_layout.addWidget(self.raw_results_text)
        
        results_container_layout.addWidget(raw_results_group)
        
        # Action buttons
        actions_widget = QWidget()
        actions_layout = QHBoxLayout(actions_widget)
        actions_layout.setContentsMargins(0, 0, 0, 0)
        
        self.save_report_button = QPushButton("💾 Save Report")
        self.save_report_button.setObjectName("secondary-button")
        self.save_report_button.clicked.connect(self.save_report)
        actions_layout.addWidget(self.save_report_button)
        
        self.export_json_button = QPushButton("📄 Export JSON")
        self.export_json_button.setObjectName("secondary-button")
        self.export_json_button.clicked.connect(self.export_json)
        actions_layout.addWidget(self.export_json_button)
        
        actions_layout.addStretch()
        
        self.new_scan_button = QPushButton("🔄 New Scan")
        self.new_scan_button.setObjectName("primary-button")
        self.new_scan_button.clicked.connect(self.reset_scan)
        actions_layout.addWidget(self.new_scan_button)
        
        results_container_layout.addWidget(actions_widget)
        
        results_layout.addWidget(self.results_container)
        
        layout.addWidget(results_group)
    
    def setup_connections(self):
        """Setup signal connections"""
        # File list selection
        self.files_list.itemSelectionChanged.connect(self.on_file_selection_changed)
    
    def dragEnterEvent(self, event: QDragEnterEvent):
        """Handle drag enter event"""
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
    
    def dragMoveEvent(self, event: QDragMoveEvent):
        """Handle drag move event"""
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
    
    def dropEvent(self, event: QDropEvent):
        """Handle drop event"""
        files = []
        for url in event.mimeData().urls():
            file_path = url.toLocalFile()
            if os.path.isfile(file_path) and self.is_valid_email_file(file_path):
                files.append(file_path)
        
        if files:
            self.add_files(files)
            event.acceptProposedAction()
    
    def is_valid_email_file(self, file_path):
        """Check if file is a valid email file"""
        valid_extensions = ['.eml', '.msg']
        return any(file_path.lower().endswith(ext) for ext in valid_extensions)
    
    def on_files_selected(self, files):
        """Handle file selection"""
        if isinstance(files, str):
            if not files:
                return
            file_list = [p for p in files.split(";") if p]
        else:
            file_list = list(files or [])
        
        valid_files = [p for p in file_list if self.is_valid_email_file(p)]
        if not valid_files:
            show_warning_dialog(self, "Invalid Files", "Please select .eml or .msg email files.")
            return
        
        self.add_files(valid_files)
    
    def add_files(self, files):
        """Add files to the list"""
        for file_path in files:
            if file_path not in self.selected_files:
                self.selected_files.append(file_path)
                
                # Add to list widget
                item_text = f"📧 {os.path.basename(file_path)}"
                item = QListWidgetItem(item_text)
                item.setData(Qt.UserRole, file_path)
                self.files_list.addItem(item)
        
        self.update_scan_button_state()
    
    def on_file_selection_changed(self):
        """Handle file selection change"""
        has_selection = bool(self.files_list.selectedItems())
        self.remove_file_button.setEnabled(has_selection)
    
    def remove_selected_file(self):
        """Remove selected file from list"""
        selected_items = self.files_list.selectedItems()
        for item in selected_items:
            file_path = item.data(Qt.UserRole)
            if file_path in self.selected_files:
                self.selected_files.remove(file_path)
            self.files_list.takeItem(self.files_list.row(item))
        
        self.update_scan_button_state()
    
    def update_scan_button_state(self):
        """Update scan button state"""
        has_files = len(self.selected_files) > 0
        self.scan_button.setEnabled(has_files)
    
    def start_scan(self):
        """Start email scan (supports batch scanning)"""
        if not self.selected_files:
            show_warning_dialog(self, "No Files", "Please select email files to analyze.")
            return
        
        self.batch_queue = list(self.selected_files)
        self.batch_results = []
        self.batch_mode = len(self.batch_queue) > 1
        self.set_scanning_state(True)
        self._start_next_in_batch()
    
    def _start_next_in_batch(self):
        """Start scanning the next email in the batch queue"""
        if not getattr(self, 'batch_queue', []):
            # Batch finished
            self._finalize_batch()
            return
        
        email_path = self.batch_queue.pop(0)
        scan_attachments = self.scan_attachments_checkbox.isChecked()
        self.status_widget.set_status("running", f"Analyzing {os.path.basename(email_path)}...")
        
        self.current_scan_worker = EmailScanWorker(email_path, scan_attachments)
        self.current_scan_worker.progress_updated.connect(self.update_progress)
        self.current_scan_worker.result_ready.connect(self.handle_scan_result)
        self.current_scan_worker.error_occurred.connect(self.handle_scan_error)
        self.current_scan_worker.finished.connect(self.scan_finished)
        self.current_scan_worker.start()
    
    def stop_scan(self):
        """Stop current scan"""
        if self.current_scan_worker and self.current_scan_worker.isRunning():
            self.current_scan_worker.stop()
            self.current_scan_worker.quit()
            self.current_scan_worker.wait()
            
            self.status_widget.set_status("warning", "Analysis stopped by user")
            self.set_scanning_state(False)
    
    def update_progress(self, message, progress):
        """Update scan progress"""
        self.progress_label.setText(message)
        
        # Update loading animation text
        if hasattr(self.loading_widget, 'set_text'):
            self.loading_widget.set_text(message)
    
    def handle_scan_result(self, result):
        """Handle scan result"""
        try:
            # Display results
            self.display_results(result)
            
            # Batch aggregation
            if getattr(self, 'batch_mode', False):
                self.batch_results.append(result)
                if getattr(self, 'batch_queue', []):
                    QTimer.singleShot(50, self._start_next_in_batch)
                    return
                else:
                    self._finalize_batch()
            
            # Emit completion signal
            self.scan_completed.emit(result)
            
            # Update status
            risk_score = result.get("score", 0.0)
            verdict = get_risk_text(risk_score)
            self.status_widget.set_status("ready", f"Analysis completed: {verdict}")
            
        except Exception as e:
            self.handle_scan_error(f"Error displaying results: {str(e)}")
    
    def handle_scan_error(self, error_message):
        """Handle scan error"""
        self.status_widget.set_status("error", f"Analysis failed: {error_message}")
        show_error_dialog(self, "Analysis Error", "Email analysis failed", error_message)
        self.set_scanning_state(False)
    
    def scan_finished(self):
        """Handle scan completion"""
        if not getattr(self, 'batch_mode', False):
            self.set_scanning_state(False)
        self.current_scan_worker = None
    
    def display_results(self, result):
        """Display scan results"""
        # Update result card
        self.result_card.set_result(result)
        
        # Update risk factors
        risk_factors = result.get("risk_factors", [])
        self.risk_factors_card.set_factors(risk_factors)
        
        # Update IOCs
        iocs = result.get("iocs", {})
        self.iocs_card.set_iocs(iocs)
        
        # Update sandbox (email body)
        sb = {}
        if "url_sandbox" in result:
            sb["url_sandbox"] = result.get("url_sandbox")
        self.sandbox_card.set_data(sb)
        
        # Update attachments analysis
        attachments_analysis = result.get("attachments_analysis", [])
        if attachments_analysis:
            self.attachments_group.show()
            self.attachments_table.setRowCount(len(attachments_analysis))
            
            for row, attachment in enumerate(attachments_analysis):
                # Handle error case
                if "error" in attachment:
                    self.attachments_table.setItem(row, 0, QTableWidgetItem(f"{attachment.get('filename')} (Error)"))
                    self.attachments_table.setItem(row, 1, QTableWidgetItem("-"))
                    self.attachments_table.setItem(row, 2, QTableWidgetItem("ERROR"))
                    continue
                
                res = attachment.get("result", {})
                
                # Filename
                filename = attachment.get("filename", "Unknown")
                self.attachments_table.setItem(row, 0, QTableWidgetItem(filename))
                
                # Risk Score
                score = res.get("score", 0.0)
                score_item = QTableWidgetItem(f"{score:.2f}")
                score_item.setTextAlignment(Qt.AlignCenter)
                self.attachments_table.setItem(row, 1, score_item)
                
                # Verdict
                verdict = res.get("verdict", "UNKNOWN")
                verdict_item = QTableWidgetItem(verdict)
                verdict_item.setTextAlignment(Qt.AlignCenter)
                verdict_item.setForeground(get_risk_color(score))
                self.attachments_table.setItem(row, 2, verdict_item)
                
                # Action
                details_btn = QPushButton("View Details")
                details_btn.setCursor(Qt.PointingHandCursor)
                details_btn.clicked.connect(lambda checked=False, r=res: self._show_attachment_details(r))
                self.attachments_table.setCellWidget(row, 3, details_btn)
                
        else:
            self.attachments_group.hide()
        
        # Update raw results
        raw_text = json.dumps(result, indent=2, default=str)
        self.raw_results_text.setPlainText(raw_text)
        
        # Show results container
        self.results_container.show()
    
    def _show_attachment_details(self, result):
        """Show details for an attachment"""
        dialog = ScanResultDialog(result, self)
        dialog.exec()
    
    def set_scanning_state(self, scanning):
        """Set scanning state UI"""
        if scanning:
            self.scan_button.setEnabled(False)
            self.file_selector.setEnabled(False)
            self.files_list.setEnabled(False)
            self.scan_attachments_checkbox.setEnabled(False)
            self.remove_file_button.setEnabled(False)
            self.progress_widget.show()
            self.results_container.hide()
            
            # Reset results
            self.result_card.set_result({})
            self.risk_factors_card.set_factors([])
            self.iocs_card.set_iocs({})
            try:
                self.attachments_table.setRowCount(0)
            except Exception:
                pass
            self.raw_results_text.clear()
        else:
            self.scan_button.setEnabled(True)
            self.file_selector.setEnabled(True)
            self.files_list.setEnabled(True)
            self.scan_attachments_checkbox.setEnabled(True)
            self.update_scan_button_state()
            self.on_file_selection_changed()
            self.progress_widget.hide()
            self.batch_mode = False
            self.batch_results = []
            self.batch_queue = []
    
    def _finalize_batch(self):
        """Finalize batch scanning and display aggregated results"""
        try:
            import json
            aggregated_text = json.dumps(self.batch_results, indent=2, default=str)
            self.raw_results_text.setPlainText(aggregated_text)
            self.status_widget.set_status("ready", f"Batch analysis completed: {len(self.batch_results)} files")
        finally:
            self.set_scanning_state(False)
    
    def reset_scan(self):
        """Reset scan UI"""
        self.selected_files.clear()
        self.files_list.clear()
        self.results_container.hide()
        self.status_widget.set_status("ready", "Ready for email analysis")
        self.update_scan_button_state()
    
    def save_report(self):
        """Save scan report"""
        try:
            from megatron_utils import generate_report, compute_summary
            results = []
            # Prefer batch results if present
            if hasattr(self, 'batch_results') and self.batch_results:
                results = list(self.batch_results)
            elif hasattr(self.result_card, 'current_result') and self.result_card.current_result:
                results = [self.result_card.current_result]
            if not results:
                show_warning_dialog(self, "No Results", "No analysis results to save.")
                return
            summary = compute_summary(results)
            report_path = generate_report(results, summary=summary)
            show_info_dialog(self, "Report Saved", f"Report saved to:\n{report_path}")
        except Exception as e:
            show_error_dialog(self, "Report Error", "Failed to save report", str(e))
    
    def export_json(self):
        """Export results as JSON"""
        from PySide6.QtWidgets import QFileDialog
        
        # Get current results
        if not hasattr(self.result_card, 'current_result'):
            show_warning_dialog(self, "No Results", "No analysis results to export.")
            return
        
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export JSON Report",
            f"email_analysis_report_{int(time.time())}.json",
            "JSON Files (*.json)"
        )
        
        if file_path:
            try:
                with open(file_path, 'w', encoding='utf-8') as f:
                    json.dump(self.result_card.current_result, f, indent=2, default=str)
                
                show_info_dialog(self, "Export Complete", f"Results exported to {file_path}")
                
            except Exception as e:
                show_error_dialog(self, "Export Error", "Failed to export results", str(e))
    
    def showEvent(self, event):
        """Handle show event"""
        super().showEvent(event)
        # Focus file selector when view becomes visible
        QTimer.singleShot(100, lambda: self.file_selector.setFocus())
