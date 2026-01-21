"""
MEGATRON GUI - URL Scan Module
URL scanning interface with real-time analysis
"""

from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QFrame,
                                QLabel, QPushButton, QTextEdit, QLineEdit,
                                QScrollArea, QGroupBox, QSpacerItem, QSizePolicy)
from PySide6.QtCore import Qt, Signal, QThread, QTimer, QPropertyAnimation
from PySide6.QtGui import QFont, QIcon
import os
import sys
import time
from datetime import datetime

from gui.gui_utils import (ScanResultCard, RiskFactorCard, IOCWidget,
                          LoadingWidget, StatusWidget, show_error_dialog,
                          show_info_dialog, show_warning_dialog,
                          get_risk_color, get_risk_text, SandboxCard)


class URLScanWorker(QThread):
    """Worker thread for URL scanning"""
    
    progress_updated = Signal(str, float)  # message, progress
    result_ready = Signal(dict)  # scan result
    error_occurred = Signal(str)  # error message
    
    def __init__(self, url):
        super().__init__()
        self.url = url
        self.should_stop = False
    
    def run(self):
        """Perform URL scan in background"""
        try:
            self.progress_updated.emit("Initializing scan...", 0.0)
            
            # Import MEGATRON modules
            sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
            
            try:
                from megatron import analyze_target
            except ImportError:
                self.error_occurred.emit("MEGATRON utilities not found")
                return
            
            if self.should_stop:
                return
            
            self.progress_updated.emit("Analyzing URL structure...", 20.0)
            time.sleep(0.5)  # Simulate analysis time
            
            if self.should_stop:
                return
            
            self.progress_updated.emit("Checking threat intelligence...", 40.0)
            time.sleep(0.5)
            
            if self.should_stop:
                return
            
            self.progress_updated.emit("Running detection engines...", 60.0)
            
            # Perform actual scan
            start_time = time.time()
            
            try:
                result = analyze_target("url", self.url)
            except Exception as e:
                self.error_occurred.emit(f"Scan failed: {str(e)}")
                return
            
            if self.should_stop:
                return
            
            duration = time.time() - start_time
            
            self.progress_updated.emit("Finalizing results...", 90.0)
            
            # Add metadata
            result["target"] = self.url
            result["scan_type"] = "url"
            result["scan_time"] = datetime.now().isoformat()
            result["duration"] = duration
            result["status"] = "completed"
            
            self.progress_updated.emit("Scan completed", 100.0)
            self.result_ready.emit(result)
            
        except Exception as e:
            self.error_occurred.emit(f"Unexpected error: {str(e)}")
    
    def stop(self):
        """Stop the scan"""
        self.should_stop = True


class URLScanView(QWidget):
    """URL scanning view for MEGATRON GUI"""
    
    scan_completed = Signal(dict)  # scan result
    status_message = Signal(str)
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.current_scan_worker = None
        self.setup_ui()
        self.setup_connections()
    
    def setup_ui(self):
        """Initialize the URL scan UI"""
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
        scroll_area.setObjectName("url-scan-scroll")
        
        scroll_widget = QWidget()
        scroll_layout = QVBoxLayout(scroll_widget)
        scroll_layout.setContentsMargins(0, 0, 0, 0)
        scroll_layout.setSpacing(24)
        
        # Input section
        self.create_input_section(scroll_layout)
        
        # Results section
        self.create_results_section(scroll_layout)
        
        # Add spacer
        scroll_layout.addSpacerItem(QSpacerItem(20, 40, QSizePolicy.Minimum, QSizePolicy.Expanding))
        
        scroll_area.setWidget(scroll_widget)
        main_layout.addWidget(scroll_area)
    
    def create_header(self, layout):
        """Create header section"""
        header_widget = QWidget()
        header_widget.setObjectName("url-scan-header")
        header_layout = QHBoxLayout(header_widget)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(16)
        
        # Title and description
        title_desc_widget = QWidget()
        title_desc_layout = QVBoxLayout(title_desc_widget)
        title_desc_layout.setContentsMargins(0, 0, 0, 0)
        title_desc_layout.setSpacing(6)
        
        title_label = QLabel("URL Scan")
        title_label.setObjectName("url-scan-title")
        title_font = QFont()
        title_font.setPointSize(20)
        title_font.setWeight(QFont.Weight.Bold)
        title_label.setFont(title_font)
        title_desc_layout.addWidget(title_label)
        
        desc_label = QLabel("Analyze suspicious URLs for phishing and malicious content")
        desc_label.setObjectName("url-scan-desc")
        desc_font = QFont()
        desc_font.setPointSize(13)
        desc_font.setWeight(QFont.Weight.Normal)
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
        input_group = QGroupBox("URL Input")
        input_group.setObjectName("url-input-group")
        input_layout = QVBoxLayout(input_group)
        input_layout.setSpacing(16)
        input_layout.setContentsMargins(0, 0, 0, 0)
        
        # URL input field
        url_widget = QWidget()
        url_layout = QHBoxLayout(url_widget)
        url_layout.setContentsMargins(0, 0, 0, 0)
        url_layout.setSpacing(12)
        
        self.url_input = QLineEdit()
        self.url_input.setObjectName("url-input")
        self.url_input.setPlaceholderText("Enter URL to analyze (e.g., https://suspicious-site.com)")
        self.url_input.setMinimumHeight(44)
        url_font = QFont()
        url_font.setPointSize(13)
        self.url_input.setFont(url_font)
        url_layout.addWidget(self.url_input)
        
        # Scan button
        self.scan_button = QPushButton("🔍 Scan URL")
        self.scan_button.setObjectName("scanButton")
        self.scan_button.setMinimumHeight(44)
        self.scan_button.setMinimumWidth(140)
        self.scan_button.clicked.connect(self.start_scan)
        url_layout.addWidget(self.scan_button)
        
        input_layout.addWidget(url_widget)
        
        # Quick examples
        examples_widget = QWidget()
        examples_layout = QVBoxLayout(examples_widget)
        examples_layout.setContentsMargins(0, 0, 0, 0)
        examples_layout.setSpacing(8)
        
        examples_label = QLabel("Quick Examples:")
        examples_label.setObjectName("examples-label")
        examples_font = QFont()
        examples_font.setPointSize(12)
        examples_font.setWeight(QFont.Weight.Medium)
        examples_label.setFont(examples_font)
        examples_layout.addWidget(examples_label)
        
        examples_buttons_layout = QHBoxLayout()
        examples_buttons_layout.setSpacing(12)
        examples_buttons_layout.setContentsMargins(0, 0, 0, 0)
        
        examples = [
            ("Phishing Example", "https://fake-bank-login.com"),
            ("Suspicious Domain", "https://suspicious-domain.xyz"),
            ("Short URL", "https://bit.ly/abc123"),
            ("Clean URL", "https://google.com")
        ]
        
        for name, url in examples:
            btn = QPushButton(name)
            btn.setObjectName("example-button")
            btn.setProperty("url", url)
            btn.setMinimumHeight(36)
            btn.clicked.connect(self.load_example_url)
            examples_buttons_layout.addWidget(btn)
        
        examples_buttons_layout.addStretch()
        examples_layout.addLayout(examples_buttons_layout)
        
        input_layout.addWidget(examples_widget)
        
        layout.addWidget(input_group)
    
    def create_results_section(self, layout):
        """Create results section"""
        results_group = QGroupBox("Scan Results")
        results_group.setObjectName("url-results-group")
        results_layout = QVBoxLayout(results_group)
        results_layout.setSpacing(15)
        
        # Progress section
        self.progress_widget = QWidget()
        self.progress_widget.setObjectName("progress-widget")
        self.progress_widget.hide()
        
        progress_layout = QVBoxLayout(self.progress_widget)
        progress_layout.setContentsMargins(0, 0, 0, 0)
        
        self.progress_label = QLabel("Initializing scan...")
        self.progress_label.setObjectName("progress-label")
        progress_layout.addWidget(self.progress_label)
        
        # Loading widget
        self.loading_widget = LoadingWidget()
        progress_layout.addWidget(self.loading_widget)
        
        # Stop button
        self.stop_button = QPushButton("⏹ Stop Scan")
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
        
        # Sandbox findings
        self.sandbox_card = SandboxCard("URL Sandbox Findings")
        results_container_layout.addWidget(self.sandbox_card)
        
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
        # URL input validation
        self.url_input.textChanged.connect(self.validate_url_input)
        
        # Enter key support
        self.url_input.returnPressed.connect(self.start_scan)
    
    def validate_url_input(self):
        """Validate URL input and update UI"""
        url = self.url_input.text().strip()
        is_valid = self.is_valid_url(url)
        
        if is_valid:
            self.url_input.setStyleSheet("")  # Clear any error styling
            self.scan_button.setEnabled(True)
        else:
            if url:  # Only show error if there's text
                self.url_input.setStyleSheet("border: 2px solid #ef4444;")
            self.scan_button.setEnabled(False)
    
    def is_valid_url(self, url):
        """Check if URL is valid"""
        if not url:
            return False
        
        # Accept domain URLs and IPv4 URLs, optional scheme and port
        import re
        pattern = re.compile(
            r'^(?:(?:https?|ftp):\/\/)?'                              # scheme (optional)
            r'(?:'                                                    # start host group
            r'(?:\d{1,3}\.){3}\d{1,3}'                                # IPv4
            r'|'                                                      # or
            r'(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}'                       # domain
            r')'
            r'(?:\:\d{1,5})?'                                         # port (optional)
            r'(?:\/[^\s]*)?$'                                         # path/query (optional)
        )
        return bool(pattern.match(url))
    
    def load_example_url(self):
        """Load example URL into input field"""
        button = self.sender()
        if button:
            url = button.property("url")
            if url:
                self.url_input.setText(url)
    
    def start_scan(self):
        """Start URL scan"""
        url = self.url_input.text().strip()
        
        if not url:
            show_warning_dialog(self, "No URL", "Please enter a URL to scan.")
            return
        
        if not self.is_valid_url(url):
            show_warning_dialog(self, "Invalid URL", "Please enter a valid URL.")
            return
        
        # Update UI
        self.set_scanning_state(True)
        self.status_widget.set_status("running", f"Scanning {url}...")
        
        # Create and start worker thread
        self.current_scan_worker = URLScanWorker(url)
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
            
            self.status_widget.set_status("warning", "Scan stopped by user")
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
        self.status_widget.set_status("error", f"Scan failed: {error_message}")
        show_error_dialog(self, "Scan Error", "URL scan failed", error_message)
        self.set_scanning_state(False)
    
    def scan_finished(self):
        """Handle scan completion"""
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
        
        # Update sandbox
        sb = {}
        if "url_sandbox" in result:
            sb = {"url_sandbox": result.get("url_sandbox")}
        self.sandbox_card.set_data(sb)
        
        # Update raw results
        import json
        raw_text = json.dumps(result, indent=2, default=str)
        self.raw_results_text.setPlainText(raw_text)
        
        # Show results container
        self.results_container.show()
    
    def stop_scan(self):
        """Stop current scan if running"""
        if self.current_scan_worker and self.current_scan_worker.isRunning():
            try:
                self.current_scan_worker.stop()
                self.current_scan_worker.quit()
                self.current_scan_worker.wait()
            except Exception:
                pass
            self.set_scanning_state(False)
            self.status_widget.set_status("warning", "URL scan stopped")
            self.current_scan_worker = None
    
    def set_scanning_state(self, scanning):
        """Set scanning state UI"""
        if scanning:
            self.scan_button.setEnabled(False)
            self.url_input.setEnabled(False)
            self.progress_widget.show()
            self.results_container.hide()
            
            # Reset results
            self.result_card.set_result({})
            self.risk_factors_card.set_factors([])
            self.iocs_card.set_iocs({})
            self.raw_results_text.clear()
        else:
            self.scan_button.setEnabled(True)
            self.url_input.setEnabled(True)
            self.progress_widget.hide()
    
    def reset_scan(self):
        """Reset scan UI"""
        self.url_input.clear()
        self.results_container.hide()
        self.status_widget.set_status("ready", "Ready for URL scan")
        self.url_input.setFocus()
    
    def save_report(self):
        """Save scan report"""
        try:
            from megatron_utils import generate_report, compute_summary
            results = []
            if hasattr(self.result_card, 'current_result') and self.result_card.current_result:
                results = [self.result_card.current_result]
            if not results:
                show_warning_dialog(self, "No Results", "No scan results to save.")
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
            show_warning_dialog(self, "No Results", "No scan results to export.")
            return
        
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export JSON Report",
            f"url_scan_report_{int(time.time())}.json",
            "JSON Files (*.json)"
        )
        
        if file_path:
            try:
                import json
                with open(file_path, 'w', encoding='utf-8') as f:
                    json.dump(self.result_card.current_result, f, indent=2, default=str)
                
                show_info_dialog(self, "Export Complete", f"Results exported to {file_path}")
                
            except Exception as e:
                show_error_dialog(self, "Export Error", "Failed to export results", str(e))
    
    def showEvent(self, event):
        """Handle show event"""
        super().showEvent(event)
        # Focus URL input when view becomes visible
        QTimer.singleShot(100, lambda: self.url_input.setFocus())
