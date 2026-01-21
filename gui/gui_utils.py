"""
MEGATRON GUI - Shared Utilities and Widgets
Common GUI components and utility functions
"""

from PySide6.QtWidgets import (QWidget, QFrame, QLabel, QProgressBar, 
                                QVBoxLayout, QHBoxLayout, QPushButton,
                                QTextEdit, QFileDialog, QMessageBox, QSpacerItem,
                                QSizePolicy, QDialog, QTabWidget, QTableWidget,
                                QTableWidgetItem, QHeaderView)
from PySide6.QtCore import Qt, QThread, Signal, QTimer, QPropertyAnimation, QRect
from PySide6.QtGui import QFont, QPalette, QColor, QIcon
import os
import json
from datetime import datetime
from pathlib import Path

def get_risk_color(score: float) -> str:
    """Return color based on risk score."""
    if score < 0.35:
        return "#22c55e"
    elif score < 0.60:
        return "#eab308"
    elif score < 0.90:
        return "#f97316"
    else:
        return "#ef4444"

def get_risk_text(score: float) -> str:
    """Return risk text based on score."""
    if score < 0.35:
        return "LOW"
    elif score < 0.60:
        return "MEDIUM"
    elif score < 0.90:
        return "HIGH"
    else:
        return "CRITICAL"



class RiskScoreWidget(QWidget):
    """Custom widget for displaying risk scores with visual indicators"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.risk_score = 0.0
        self.setup_ui()
    
    def setup_ui(self):
        """Initialize the widget UI"""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        
        # Score label
        self.score_label = QLabel("Risk Score: 0.0")
        self.score_label.setAlignment(Qt.AlignCenter)
        font = QFont()
        font.setPointSize(18)
        font.setWeight(QFont.Weight.Bold)
        self.score_label.setFont(font)
        layout.addWidget(self.score_label)
        
        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedHeight(16)
        layout.addWidget(self.progress_bar)
        
        # Verdict label
        self.verdict_label = QLabel("LOW")
        self.verdict_label.setAlignment(Qt.AlignCenter)
        verdict_font = QFont()
        verdict_font.setPointSize(13)
        verdict_font.setWeight(QFont.Weight.Bold)
        self.verdict_label.setFont(verdict_font)
        layout.addWidget(self.verdict_label)
    
    def set_risk_score(self, score):
        """Set and display risk score"""
        self.risk_score = score
        
        # Update score label
        self.score_label.setText(f"Risk Score: {score:.1f}")
        
        # Update progress bar
        self.progress_bar.setValue(int(score * 100))
        
        # Update verdict
        verdict = get_risk_text(score)
        self.verdict_label.setText(verdict)
        
        # Update colors based on risk level
        color = get_risk_color(score)
        self.score_label.setStyleSheet(f"color: {color};")
        self.verdict_label.setStyleSheet(f"color: {color};")
        
        # Update progress bar style
        self.progress_bar.setStyleSheet(f"""
            QProgressBar::chunk {{
                background-color: {color};
                border-radius: 6px;
            }}
        """)


class RiskFactorCard(QFrame):
    """Card widget for displaying risk factors"""
    
    def __init__(self, title="Risk Factors", parent=None):
        super().__init__(parent)
        self.title = title
        self.factors = []
        self.setup_ui()
    
    def setup_ui(self):
        """Initialize the card UI"""
        self.setObjectName("risk-factor-card")
        self.setProperty("class", "card")
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        
        # Title
        title_label = QLabel(self.title)
        title_label.setObjectName("card-title")
        title_font = QFont()
        title_font.setPointSize(13)
        title_font.setWeight(QFont.Weight.Bold)
        title_label.setFont(title_font)
        layout.addWidget(title_label)
        
        # Factors container
        self.factors_container = QWidget()
        self.factors_layout = QVBoxLayout(self.factors_container)
        self.factors_layout.setContentsMargins(0, 0, 0, 0)
        self.factors_layout.setSpacing(8)
        layout.addWidget(self.factors_container)
        
        layout.addItem(QSpacerItem(20, 40, QSizePolicy.Minimum, QSizePolicy.Expanding))
    
    def set_factors(self, factors):
        """Set and display risk factors"""
        self.factors = factors
        
        # Clear existing factors
        while self.factors_layout.count():
            child = self.factors_layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()
        
        # Add new factors
        for factor in factors:
            factor_widget = self.create_factor_widget(factor)
            self.factors_layout.addWidget(factor_widget)
    
    def create_factor_widget(self, factor):
        """Create widget for a single risk factor"""
        widget = QWidget()
        layout = QHBoxLayout(widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        if isinstance(factor, dict):
            severity = factor.get("severity", "low")
            description = factor.get("description", "Unknown factor")
            score = factor.get("score", 0.0)
        else:
            severity = "medium"  # Default severity for string factors
            description = str(factor)
            score = 0.1  # Default score

        # Severity indicator
        severity_colors = {
            "low": "#22c55e",
            "medium": "#eab308",
            "high": "#f97316",
            "critical": "#ef4444"
        }
        
        severity_label = QLabel("●")
        severity_label.setStyleSheet(f"color: {severity_colors.get(severity, '#22c55e')}; font-size: 16px;")
        layout.addWidget(severity_label)
        
        # Factor description
        desc_label = QLabel(description)
        desc_label.setWordWrap(True)
        layout.addWidget(desc_label)
        
        # Score contribution
        score_label = QLabel(f"+{score:.2f}")
        score_label.setStyleSheet(f"color: {severity_colors.get(severity, '#22c55e')}; font-weight: bold;")
        layout.addWidget(score_label)
        
        layout.setStretch(1, 1)  # Stretch description
        
        return widget


class IOCWidget(QFrame):
    """Widget for displaying Indicators of Compromise (IOCs)"""
    
    def __init__(self, title="Indicators of Compromise", parent=None):
        super().__init__(parent)
        self.title = title
        self.iocs = {}
        self.setup_ui()
    
    def setup_ui(self):
        """Initialize the IOC widget UI"""
        self.setObjectName("ioc-widget")
        self.setProperty("class", "card")
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        
        title_label = QLabel(self.title)
        title_label.setObjectName("card-title")
        title_font = QFont()
        title_font.setPointSize(13)
        title_font.setWeight(QFont.Weight.Bold)
        title_label.setFont(title_font)
        layout.addWidget(title_label)
        
        self.ioc_types_layout = QVBoxLayout()
        self.ioc_types_layout.setContentsMargins(0, 0, 0, 0)
        self.ioc_types_layout.setSpacing(12)
        layout.addLayout(self.ioc_types_layout)
        
        layout.addItem(QSpacerItem(20, 40, QSizePolicy.Minimum, QSizePolicy.Expanding))
    
    def set_iocs(self, iocs):
        """Set and display IOCs"""
        self.iocs = iocs or {}
        
        while self.ioc_types_layout.count():
            child = self.ioc_types_layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()
            elif child.layout():
                self.clear_layout(child.layout())
        
        for ioc_type, values in self.iocs.items():
            if values:
                ioc_type_widget = self.create_ioc_type_widget(ioc_type, values)
                self.ioc_types_layout.addWidget(ioc_type_widget)
    
    def create_ioc_type_widget(self, ioc_type, values):
        """Create widget for a specific IOC type"""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        
        type_label = QLabel(str(ioc_type).upper())
        type_label.setObjectName("ioc-type")
        type_font = QFont()
        type_font.setPointSize(12)
        type_font.setWeight(QFont.Weight.Bold)
        type_label.setFont(type_font)
        layout.addWidget(type_label)
        
        for value in list(values)[:10]:
            value_label = QLabel(f"  • {value}")
            value_label.setObjectName("ioc-value")
            value_label.setProperty("class", "tech-data")
            value_label.setWordWrap(True)
            value_label.setFont(QFont("Consolas", 11))
            layout.addWidget(value_label)
        
        if hasattr(values, "__len__") and len(values) > 10:
            more_label = QLabel(f"  ... and {len(values) - 10} more")
            more_label.setObjectName("ioc-more")
            more_label.setStyleSheet("color: #94a3b8; font-style: italic;")
            more_label.setFont(QFont("Consolas", 11))
            layout.addWidget(more_label)
        
        return widget
    
    def clear_layout(self, layout):
        """Clear all widgets from a layout"""
        while layout.count():
            child = layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()
            elif child.layout():
                self.clear_layout(child.layout())

class SandboxCard(QFrame):
    def __init__(self, title="Sandbox Findings", parent=None):
        super().__init__(parent)
        self.title = title
        self.data = {}
        self.setup_ui()
    
    def setup_ui(self):
        self.setObjectName("sandbox-card")
        self.setProperty("class", "card")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)
        title_label = QLabel(self.title)
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title_label.setFont(title_font)
        layout.addWidget(title_label)
        self.content_layout = QVBoxLayout()
        self.content_layout.setContentsMargins(0, 0, 0, 0)
        self.content_layout.setSpacing(6)
        layout.addLayout(self.content_layout)
        self.confidence_label = QLabel("Confidence: 0.00")
        layout.addWidget(self.confidence_label)
    
    def set_data(self, sandbox):
        self.data = sandbox or {}
        while self.content_layout.count():
            child = self.content_layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()
        items = []
        if "static_sandbox" in self.data:
            s = self.data["static_sandbox"]
            items = [
                ("HTML Forms", s.get("html_forms")),
                ("Password Fields", s.get("password_fields")),
                ("External POST", s.get("external_post")),
                ("JS Obfuscation", s.get("js_obfuscation")),
                ("Macro Autoexec", s.get("macro_autoexec")),
                ("Macro Shell", s.get("macro_shell")),
                ("PDF JS", s.get("pdf_js")),
                ("PDF OpenAction", s.get("pdf_openaction")),
                ("PDF Launch", s.get("pdf_launch")),
            ]
            self.confidence_label.setText(f"Confidence: {float(s.get('confidence', 0.0)):.2f}")
        elif "url_sandbox" in self.data:
            u = self.data["url_sandbox"]
            items = [
                ("Redirect Count", u.get("redirect_count")),
                ("Final Domain", u.get("final_domain")),
                ("Password Form", u.get("password_form")),
                ("POST External", u.get("post_target_external")),
                ("Auto Download", u.get("auto_download")),
                ("Clipboard Access", u.get("clipboard_access")),
                ("Keylogging", u.get("keylogging_indicators")),
            ]
            self.confidence_label.setText(f"Confidence: {float(u.get('confidence', 0.0)):.2f}")
        for label, val in items:
            row = QWidget()
            hl = QHBoxLayout(row)
            hl.setContentsMargins(0, 0, 0, 0)
            l = QLabel(str(label))
            v = QLabel(str(val))
            v.setProperty("class", "tech-data")
            hl.addWidget(l)
            hl.addStretch()
            hl.addWidget(v)
            self.content_layout.addWidget(row)

class ActionButton(QPushButton):
    def __init__(self, text, parent=None):
        super().__init__(text, parent)
        self.setObjectName("actionButton")
        self.setCursor(Qt.PointingHandCursor)

class AttachmentsTableWidget(QTableWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setColumnCount(4)
        self.setHorizontalHeaderLabels(["Filename", "Risk Score", "Verdict", "Action"])
        self.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.horizontalHeader().setSectionResizeMode(3, QHeaderView.Fixed)
        self.setEditTriggers(QTableWidget.NoEditTriggers)
        self.setSelectionBehavior(QTableWidget.SelectRows)
        self.verticalHeader().setVisible(False)

    def set_data(self, attachments_analysis):
        self.setRowCount(0)
        if not attachments_analysis:
            return
        self.setRowCount(len(attachments_analysis))
        for row, attachment in enumerate(attachments_analysis):
            if "error" in attachment:
                self.setItem(row, 0, QTableWidgetItem(f"{attachment.get('filename')} (Error)"))
                self.setItem(row, 1, QTableWidgetItem("-"))
                self.setItem(row, 2, QTableWidgetItem("ERROR"))
                continue
            res = attachment.get("result", {})
            filename = attachment.get("filename", "Unknown")
            self.setItem(row, 0, QTableWidgetItem(filename))
            score = res.get("score", 0.0)
            score_item = QTableWidgetItem(f"{score:.2f}")
            score_item.setTextAlignment(Qt.AlignCenter)
            self.setItem(row, 1, score_item)
            verdict = res.get("verdict", "UNKNOWN")
            verdict_item = QTableWidgetItem(verdict)
            verdict_item.setTextAlignment(Qt.AlignCenter)
            verdict_item.setForeground(QColor(get_risk_color(score)))
            self.setItem(row, 2, verdict_item)
            details_btn = QPushButton("View Details")
            details_btn.setCursor(Qt.PointingHandCursor)
            details_btn.clicked.connect(lambda checked=False, r=res: self._show_details(r))
            self.setCellWidget(row, 3, details_btn)

    def _show_details(self, result):
        from gui.gui_utils import ScanResultDialog
        dialog = ScanResultDialog(result, self)
        dialog.exec()

class ScanResultCard(QFrame):
    """Card widget for displaying scan results"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setup_ui()
    
    def setup_ui(self):
        """Initialize the result card UI"""
        self.setObjectName("scan-result-card")
        self.setProperty("class", "card")
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(15)
        
        # Header section
        header_widget = QWidget()
        header_layout = QHBoxLayout(header_widget)
        header_layout.setContentsMargins(0, 0, 0, 0)
        
        # Target label
        self.target_label = QLabel("Target: Not specified")
        self.target_label.setObjectName("target-label")
        target_font = QFont()
        target_font.setPointSize(14)
        target_font.setBold(True)
        self.target_label.setFont(target_font)
        header_layout.addWidget(self.target_label)
        
        # Risk score widget
        self.risk_widget = RiskScoreWidget()
        header_layout.addWidget(self.risk_widget)
        header_layout.setStretch(0, 1)
        
        layout.addWidget(header_widget)
        
        # Details section
        details_widget = QWidget()
        details_layout = QHBoxLayout(details_widget)
        details_layout.setContentsMargins(0, 0, 0, 0)
        details_layout.setSpacing(20)
        
        # Left column
        left_column = QVBoxLayout()
        left_column.setSpacing(10)
        
        # Scan time
        self.scan_time_label = QLabel("Scan Time: Not available")
        left_column.addWidget(self.scan_time_label)
        
        # Duration
        self.duration_label = QLabel("Duration: Not available")
        left_column.addWidget(self.duration_label)
        
        # Status
        self.status_label = QLabel("Status: Ready")
        left_column.addWidget(self.status_label)
        
        details_layout.addLayout(left_column)
        
        # Right column
        right_column = QVBoxLayout()
        right_column.setSpacing(10)
        
        # MITRE ATT&CK IDs
        self.mitre_label = QLabel("MITRE ATT&CK: None")
        right_column.addWidget(self.mitre_label)
        
        # Detection engines
        self.engines_label = QLabel("Engines: 0/0")
        right_column.addWidget(self.engines_label)
        
        # Threat intelligence
        self.threat_intel_label = QLabel("Threat Intel: Not available")
        right_column.addWidget(self.threat_intel_label)
        
        details_layout.addLayout(right_column)
        details_layout.setStretch(0, 1)
        details_layout.setStretch(1, 1)
        
        layout.addWidget(details_widget)
        
        layout.addItem(QSpacerItem(20, 40, QSizePolicy.Minimum, QSizePolicy.Expanding))
    
    def set_result(self, result):
        """Set and display scan result"""
        self.current_result = result
        # Target
        target = result.get("target", "Unknown")
        self.target_label.setText(f"Target: {target}")
        
        # Risk score
        risk_score = result.get("score", 0.0)
        self.risk_widget.set_risk_score(risk_score)
        
        # Scan time
        scan_time = result.get("scan_time", "Unknown")
        self.scan_time_label.setText(f"Scan Time: {scan_time}")
        
        # Duration
        duration = result.get("duration", 0)
        if duration:
            self.duration_label.setText(f"Duration: {duration:.2f}s")
        else:
            self.duration_label.setText("Duration: Not available")
        
        # Status
        status = result.get("status", "Unknown")
        self.status_label.setText(f"Status: {status}")
        
        # MITRE ATT&CK IDs
        mitre_ids = result.get("mitre", [])
        if mitre_ids:
            self.mitre_label.setText(f"MITRE ATT&CK: {', '.join(mitre_ids[:5])}")
        else:
            self.mitre_label.setText("MITRE ATT&CK: None")
        
        # Detection engines
        engines_total = result.get("engines_total", 0)
        engines_detected = result.get("engines_detected", 0)
        self.engines_label.setText(f"Engines: {engines_detected}/{engines_total}")
        
        # Threat intelligence
        threat_intel = result.get("threat_intel", {})
        if threat_intel:
            self.threat_intel_label.setText("Threat Intel: Available")
        else:
            self.threat_intel_label.setText("Threat Intel: Not available")


class FileSelectorWidget(QWidget):
    """Widget for file/folder selection with drag and drop support"""
    
    file_selected = Signal(str)  # Emitted when file is selected
    
    def __init__(self, drop_text="Drag files here", dialog_title="Select File", 
                 file_filters="All Files (*)", mode="file", parent=None):
        super().__init__(parent)
        self.mode = mode
        self.drop_text = drop_text
        self.dialog_title = dialog_title
        self.file_filters = file_filters
        self.selected_path = ""
        self.setup_ui()
    
    def setup_ui(self):
        """Initialize the file selector UI"""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        
        # Selection area
        selection_widget = QFrame()
        selection_widget.setObjectName("file-selection-area")
        selection_layout = QVBoxLayout(selection_widget)
        selection_layout.setContentsMargins(20, 20, 20, 20)
        selection_layout.setSpacing(10)
        
        # Instruction label
        self.instruction_label = QLabel(self.drop_text)
        self.instruction_label.setAlignment(Qt.AlignCenter)
        self.instruction_label.setWordWrap(True)
        selection_layout.addWidget(self.instruction_label)
        
        # Path display
        self.path_label = QLabel("No file selected")
        self.path_label.setObjectName("selected-path")
        self.path_label.setAlignment(Qt.AlignCenter)
        self.path_label.setWordWrap(True)
        self.path_label.setProperty("class", "tech-data")
        selection_layout.addWidget(self.path_label)
        
        # Buttons
        button_layout = QHBoxLayout()
        button_layout.setSpacing(12)
        
        self.browse_button = QPushButton("Browse Files")
        self.browse_button.setObjectName("actionButton")
        self.browse_button.setFixedWidth(130)
        self.browse_button.setMinimumHeight(40)
        self.browse_button.clicked.connect(self.browse_file)
        button_layout.addWidget(self.browse_button)
        
        self.clear_button = QPushButton("Clear Selection")
        self.clear_button.setObjectName("secondary-button")
        self.clear_button.setFixedWidth(130)
        self.clear_button.setMinimumHeight(40)
        self.clear_button.clicked.connect(self.clear_selection)
        self.clear_button.setEnabled(False)
        button_layout.addWidget(self.clear_button)
        
        button_layout.addStretch()
        selection_layout.addLayout(button_layout)
        
        layout.addWidget(selection_widget)
        
        # Enable drag and drop
        self.setAcceptDrops(True)
    
    def browse_file(self):
        """Open file dialog to select file/folder"""
        if self.mode == "file":
            path, _ = QFileDialog.getOpenFileName(self, self.dialog_title, filter=self.file_filters)
        elif self.mode == "files":
            paths, _ = QFileDialog.getOpenFileNames(self, self.dialog_title, filter=self.file_filters)
            path = ";".join(paths) if paths else ""
        else:
            path = QFileDialog.getExistingDirectory(self, self.dialog_title)
        
        if path:
            self.set_selected_path(path)
    
    def clear_selection(self):
        """Clear current selection"""
        self.set_selected_path("")
    
    def set_selected_path(self, path):
        """Set selected path and update UI"""
        # Normalize path (strip quotes/whitespace)
        path = (path or "").strip().strip('"')
        self.selected_path = path
        
        if path:
            if self.mode == "files" and ";" in path:
                paths = path.split(";")
                display_text = f"{len(paths)} files selected"
            else:
                display_text = os.path.basename(path) if os.path.isfile(path) else path
            
            self.path_label.setText(display_text)
            self.clear_button.setEnabled(True)
            self.file_selected.emit(path)
        else:
            self.path_label.setText("No file selected")
            self.clear_button.setEnabled(False)
    
    def dragEnterEvent(self, event):
        """Handle drag enter events"""
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
        else:
            event.ignore()
    
    def dropEvent(self, event):
        """Handle drop events"""
        files = [u.toLocalFile().strip().strip('"') for u in event.mimeData().urls()]
        
        if not files:
            return
        
        if self.mode == "file" and len(files) == 1:
            self.set_selected_path(files[0])
        elif self.mode == "files":
            self.set_selected_path(";".join(files))
        elif self.mode == "folder" and len(files) == 1 and os.path.isdir(files[0]):
            self.set_selected_path(files[0])
        else:
            QMessageBox.warning(self, "Invalid Selection", 
                              "Please drop a valid file or folder.")


class AnimatedWidget(QWidget):
    """Base class for widgets with animation support"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.animations = []
    
    def fade_in(self, duration=300):
        """Fade in animation"""
        self.setVisible(True)
        animation = QPropertyAnimation(self, b"windowOpacity")
        animation.setDuration(duration)
        animation.setStartValue(0.0)
        animation.setEndValue(1.0)
        animation.start()
        self.animations.append(animation)
    
    def fade_out(self, duration=300):
        """Fade out animation"""
        animation = QPropertyAnimation(self, b"windowOpacity")
        animation.setDuration(duration)
        animation.setStartValue(1.0)
        animation.setEndValue(0.0)
        animation.finished.connect(self.hide)
        animation.start()
        self.animations.append(animation)
    
    def slide_in_from_left(self, duration=300):
        """Slide in from left animation"""
        self.setVisible(True)
        start_rect = QRect(-self.width(), self.y(), self.width(), self.height())
        end_rect = QRect(self.x(), self.y(), self.width(), self.height())
        
        animation = QPropertyAnimation(self, b"geometry")
        animation.setDuration(duration)
        animation.setStartValue(start_rect)
        animation.setEndValue(end_rect)
        animation.start()
        self.animations.append(animation)


class LoadingWidget(QWidget):
    """Loading indicator widget"""
    
    def __init__(self, text="Loading...", parent=None):
        super().__init__(parent)
        self.text = text
        self.setup_ui()
        self.setup_animation()
    
    def setup_ui(self):
        """Initialize the loading widget UI"""
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignCenter)
        
        # Loading label
        self.loading_label = QLabel(self.text)
        self.loading_label.setAlignment(Qt.AlignCenter)
        font = QFont()
        font.setPointSize(14)
        self.loading_label.setFont(font)
        layout.addWidget(self.loading_label)
        
        # Progress indicator
        self.progress_label = QLabel("⠋")
        self.progress_label.setAlignment(Qt.AlignCenter)
        progress_font = QFont()
        progress_font.setPointSize(24)
        self.progress_label.setFont(progress_font)
        layout.addWidget(self.progress_label)
    
    def setup_animation(self):
        """Setup loading animation"""
        self.animation_chars = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
        self.animation_index = 0
        
        self.timer = QTimer()
        self.timer.timeout.connect(self.update_animation)
        self.timer.start(100)  # Update every 100ms
    
    def update_animation(self):
        """Update loading animation"""
        self.animation_index = (self.animation_index + 1) % len(self.animation_chars)
        self.progress_label.setText(self.animation_chars[self.animation_index])
    
    def set_text(self, text):
        """Update loading text"""
        self.text = text
        self.loading_label.setText(text)
    
    def stop_animation(self):
        """Stop the loading animation"""
        if hasattr(self, 'timer'):
            self.timer.stop()


class StatusWidget(QWidget):
    """Status indicator widget"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setup_ui()
    
    def setup_ui(self):
        """Initialize the status widget UI"""
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(5)
        
        # Status indicator
        self.status_indicator = QLabel("●")
        self.status_indicator.setObjectName("status-indicator")
        layout.addWidget(self.status_indicator)
        
        # Status text
        self.status_text = QLabel("Ready")
        self.status_text.setObjectName("status-text")
        layout.addWidget(self.status_text)
        
        layout.addStretch()
    
    def set_status(self, status, text=None):
        """Set status indicator"""
        colors = {
            "ready": "#22c55e",      # Green
            "running": "#eab308",   # Yellow
            "error": "#ef4444",     # Red
            "warning": "#f97316",   # Orange
            "info": "#3b82f6"       # Blue
        }
        
        color = colors.get(status, "#94a3b8")
        self.status_indicator.setStyleSheet(f"color: {color}; font-size: 16px;")
        
        if text:
            self.status_text.setText(text)


def show_error_dialog(parent, title, message, details=None):
    """Show error dialog with optional details"""
    msg_box = QMessageBox(parent)
    msg_box.setIcon(QMessageBox.Critical)
    msg_box.setWindowTitle(title)
    msg_box.setText(message)
    
    if details:
        msg_box.setDetailedText(details)
    
    msg_box.exec()


def show_info_dialog(parent, title, message):
    """Show information dialog"""
    msg_box = QMessageBox(parent)
    msg_box.setIcon(QMessageBox.Information)
    msg_box.setWindowTitle(title)
    msg_box.setText(message)
    msg_box.exec()


def show_warning_dialog(parent, title, message):
    """Show warning dialog"""
    msg_box = QMessageBox(parent)
    msg_box.setIcon(QMessageBox.Warning)
    msg_box.setWindowTitle(title)
    msg_box.setText(message)
    msg_box.exec()


class ClipboardScanWorker(QThread):
    """Worker thread for scanning clipboard content."""
    scan_completed = Signal(dict)
    scan_error = Signal(str)

    def __init__(self, text_to_scan, parent=None):
        super().__init__(parent)
        self.text_to_scan = text_to_scan

    def run(self):
        """Execute the scan."""
        try:
            # This import needs to be here to be in the thread
            from megatron import analyze_clipboard_content
            
            result = analyze_clipboard_content(self.text_to_scan, verbose=False)
            self.scan_completed.emit(result)
        except Exception as e:
            self.scan_error.emit(f"An error occurred during clipboard scan: {e}")


class ScanResultDialog(QDialog):
    """A dialog to display detailed scan results."""
    def __init__(self, result, parent=None):
        super().__init__(parent)
        self.result = result
        self.setWindowTitle("Scan Result")
        # Set maximum size to fit within standard screen resolutions
        # Using 90% of typical 1080p screen height (1080 * 0.9 = 972)
        self.setMinimumSize(800, 600)
        self.setMaximumSize(1000, 900)  # Prevent exceeding screen bounds
        
        self.setup_ui()
        self.populate_data()
        
        # Center dialog on parent screen
        self.center_on_screen()

    def center_on_screen(self):
        """Center the dialog on the parent screen."""
        if self.parent() and hasattr(self.parent(), 'screen'):
            screen = self.parent().screen()
            screen_rect = screen.availableGeometry()
            dialog_rect = self.frameGeometry()
            x = screen_rect.center().x() - dialog_rect.width() // 2
            y = screen_rect.center().y() - dialog_rect.height() // 2
            self.move(max(0, x), max(0, y))

    def setup_ui(self):
        """Setup the dialog's UI."""
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(15, 15, 15, 15)
        main_layout.setSpacing(12)

        # Create scroll area for content
        from PySide6.QtWidgets import QScrollArea
        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        scroll_area.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        
        # Create a container for all content
        content_widget = QWidget()
        content_layout = QVBoxLayout(content_widget)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(12)

        # Main result card
        self.result_card = ScanResultCard()
        content_layout.addWidget(self.result_card)

        # Details in a tab widget
        self.tab_widget = QTabWidget()
        
        # Risk Factors Tab
        self.risk_factors_card = RiskFactorCard()
        self.tab_widget.addTab(self.risk_factors_card, "Risk Factors")

        # IOCs Tab
        self.iocs_widget = IOCWidget()
        self.tab_widget.addTab(self.iocs_widget, "Indicators of Compromise")

        # Sandbox Tab
        self.sandbox_card = SandboxCard("Sandbox Findings")
        self.tab_widget.addTab(self.sandbox_card, "Sandbox")

        # Attachments Tab (hidden by default)
        self.attachments_widget = AttachmentsTableWidget()
        # We don't add it yet, we add it in populate_data if needed? 
        # Or add it and hide it? QTabWidget tabs can't be easily hidden.
        # We'll add it if data exists in populate_data.
        
        content_layout.addWidget(self.tab_widget, 1)  # Give tabs flex space
        
        scroll_area.setWidget(content_widget)
        main_layout.addWidget(scroll_area, 1)  # Give scroll area flex space

        # Close button
        close_button = QPushButton("Close")
        close_button.setObjectName("primary-button")
        close_button.setMinimumHeight(36)
        close_button.clicked.connect(self.accept)
        main_layout.addWidget(close_button, 0, Qt.AlignRight)

    def populate_data(self):
        """Populate the UI with result data."""
        if not self.result:
            return

        self.result_card.set_result(self.result)
        self.risk_factors_card.set_factors(self.result.get("risk_factors", []))
        self.iocs_widget.set_iocs(self.result.get("iocs", {}))
        
        # Populate sandbox data
        sb = {}
        if "static_sandbox" in self.result:
            sb["static_sandbox"] = self.result.get("static_sandbox")
        if "url_sandbox" in self.result:
            sb["url_sandbox"] = self.result.get("url_sandbox")
        self.sandbox_card.set_data(sb)


def format_file_size(size_bytes):
    """Format file size in human readable format"""
    if size_bytes == 0:
        return "0 B"
    
    size_names = ["B", "KB", "MB", "GB", "TB"]
    i = 0
    while size_bytes >= 1024 and i < len(size_names) - 1:
        size_bytes /= 1024.0
        i += 1
    
    return f"{size_bytes:.1f} {size_names[i]}"


def format_duration(seconds):
    """Format duration in human readable format"""
    if seconds < 1:
        return f"{int(seconds * 1000)}ms"
    elif seconds < 60:
        return f"{seconds:.1f}s"
    else:
        minutes = int(seconds // 60)
        remaining_seconds = seconds % 60
        return f"{minutes}m {remaining_seconds:.1f}s"


def load_scan_history():
    """Load scan history from log file"""
    history_file = Path("megatron_history.log")
    history = []
    
    if history_file.exists():
        try:
            with open(history_file, 'r', encoding='utf-8') as f:
                for line in f:
                    if line.strip():
                        try:
                            # Parse log entry (assuming JSON format)
                            entry = json.loads(line.strip())
                            history.append(entry)
                        except json.JSONDecodeError:
                            continue
        except Exception as e:
            print(f"Error loading scan history: {e}")
    
    return history


def get_available_reports():
    """Get list of available reports aggregated from JSON files in the project reports folder."""
    reports_dir = Path(__file__).resolve().parents[1] / "reports"
    entries = []
    if not reports_dir.exists():
        return entries
    try:
        for report_file in sorted(reports_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                with open(report_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                meta = data.get("metadata", {})
                timestamp = meta.get("timestamp", "Unknown")
                results = data.get("results", [])
                for res in results:
                    entries.append({
                        "filename": report_file.name,
                        "path": str(report_file),
                        "timestamp": timestamp,
                        "scan_type": res.get("scan_type") or res.get("type", "Unknown"),
                        "target": res.get("target", "Unknown"),
                        "verdict": res.get("verdict", "UNKNOWN"),
                        "risk_score": float(res.get("score", 0.0)),
                    })
            except Exception as e:
                # Skip malformed report files
                continue
    except Exception as e:
        print(f"Error loading reports: {e}")
    # Sort newest first by timestamp string or fallback to file order
    entries.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
    return entries
