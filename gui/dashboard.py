"""
MEGATRON GUI - Dashboard View
Main dashboard with quick actions and overview
"""

from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
                                QFrame, QLabel, QPushButton, QTextEdit,
                                QScrollArea, QGroupBox, QSpacerItem, QSizePolicy)
from PySide6.QtCore import Qt, Signal, QTimer, QPropertyAnimation
from PySide6.QtGui import QFont, QIcon, QPixmap
import os
import json
from datetime import datetime
from pathlib import Path

from gui.gui_utils import (RiskScoreWidget, ScanResultCard, StatusWidget,
                          show_info_dialog, load_scan_history, get_available_reports,
                          get_risk_color, get_risk_text)


class DashboardView(QWidget):
    """Main dashboard view for MEGATRON GUI"""
    
    scan_requested = Signal(str, str)  # scan_type, target
    navigation_requested = Signal(str)  # target view name
    status_message = Signal(str)
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.scan_history = []
        self.reports = []
        self.setup_ui()
        self.load_data()
        self.setup_connections()
    
    def setup_ui(self):
        """Initialize the dashboard UI"""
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
        scroll_area.setObjectName("dashboard-scroll")
        
        scroll_widget = QWidget()
        scroll_layout = QVBoxLayout(scroll_widget)
        scroll_layout.setContentsMargins(0, 0, 0, 0)
        scroll_layout.setSpacing(24)
        
        # Quick actions section
        self.create_quick_actions(scroll_layout)
        
        # Stats section
        self.create_stats_section(scroll_layout)
        
        # Recent activity section
        self.create_recent_activity(scroll_layout)
        
        # Add spacer
        scroll_layout.addSpacerItem(QSpacerItem(20, 40, QSizePolicy.Minimum, QSizePolicy.Expanding))
        
        scroll_area.setWidget(scroll_widget)
        main_layout.addWidget(scroll_area)
    
    def create_header(self, layout):
        """Create header section"""
        header_widget = QWidget()
        header_widget.setObjectName("dashboard-header")
        header_layout = QHBoxLayout(header_widget)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(16)
        
        # Title
        title_label = QLabel("Dashboard")
        title_label.setObjectName("dashboard-title")
        title_font = QFont()
        title_font.setPointSize(20)
        title_font.setWeight(QFont.Weight.Bold)
        title_label.setFont(title_font)
        header_layout.addWidget(title_label)
        
        header_layout.addStretch()
        
        # Status indicator
        self.status_widget = StatusWidget()
        header_layout.addWidget(self.status_widget)
        
        # Refresh Now button
        refresh_btn = QPushButton("Refresh Now")
        refresh_btn.setObjectName("secondary-button")
        refresh_btn.clicked.connect(self.refresh_data)
        header_layout.addWidget(refresh_btn)
        
        layout.addWidget(header_widget)
    
    def create_quick_actions(self, layout):
        """Create quick actions section"""
        actions_group = QGroupBox("Quick Actions")
        actions_group.setObjectName("quick-actions-group")
        actions_layout = QVBoxLayout(actions_group)
        actions_layout.setSpacing(16)
        
        # Quick scan buttons
        buttons_layout = QGridLayout()
        buttons_layout.setSpacing(12)
        buttons_layout.setContentsMargins(0, 0, 0, 0)
        
        # URL Quick Scan
        url_scan_btn = self.create_action_button(
            "🌐 URL Scan",
            "Quickly analyze a suspicious URL",
            lambda: self.request_scan("url")
        )
        buttons_layout.addWidget(url_scan_btn, 0, 0)
        
        # Email Quick Scan
        email_scan_btn = self.create_action_button(
            "📧 Email Scan",
            "Analyze email messages for phishing",
            lambda: self.request_scan("email")
        )
        buttons_layout.addWidget(email_scan_btn, 0, 1)
        
        # File Quick Scan
        file_scan_btn = self.create_action_button(
            "📎 File Scan",
            "Scan file attachments",
            lambda: self.request_scan("file")
        )
        buttons_layout.addWidget(file_scan_btn, 1, 0)
        
        # Folder Quick Scan
        folder_scan_btn = self.create_action_button(
            "📁 Folder Scan",
            "Batch scan multiple files",
            lambda: self.request_scan("folder")
        )
        buttons_layout.addWidget(folder_scan_btn, 1, 1)
        
        # Clipboard Quick Scan
        clipboard_scan_btn = self.create_action_button(
            "📋 Clipboard Scan",
            "Analyze clipboard content",
            lambda: self.request_scan("clipboard")
        )
        buttons_layout.addWidget(clipboard_scan_btn, 2, 0)
        
        # Recent Reports
        recent_reports_btn = self.create_action_button(
            "📈 View Reports",
            "Browse scan history and reports",
            lambda: self.switch_to_view("reports")
        )
        buttons_layout.addWidget(recent_reports_btn, 2, 1)
        
        actions_layout.addLayout(buttons_layout)
        
        # Quick input area
        input_widget = QWidget()
        input_layout = QHBoxLayout(input_widget)
        input_layout.setContentsMargins(0, 0, 0, 0)
        input_layout.setSpacing(12)
        
        self.quick_input = QTextEdit()
        self.quick_input.setObjectName("quick-input")
        self.quick_input.setPlaceholderText("Enter URL, email content, or file path for quick scan...")
        self.quick_input.setMaximumHeight(64)
        input_layout.addWidget(self.quick_input)
        
        scan_now_btn = QPushButton("Scan Now")
        scan_now_btn.setObjectName("scanButton")
        scan_now_btn.clicked.connect(self.quick_scan)
        input_layout.addWidget(scan_now_btn)
        
        actions_layout.addWidget(input_widget)
        
        layout.addWidget(actions_group)
    
    def create_action_button(self, text, description, callback):
        """Create a styled action button"""
        button = QPushButton(text)
        button.setObjectName("actionButton")
        button.setToolTip(description)
        button.setMinimumHeight(64)
        button.clicked.connect(callback)
        
        # Set font
        font = QFont()
        font.setPointSize(12)
        font.setWeight(QFont.Weight.Bold)
        button.setFont(font)
        
        return button
    
    def create_stats_section(self, layout):
        """Create statistics section"""
        stats_group = QGroupBox("Statistics")
        stats_group.setObjectName("stats-group")
        stats_layout = QGridLayout(stats_group)
        stats_layout.setSpacing(16)
        stats_layout.setContentsMargins(0, 0, 0, 0)
        
        # Time window selector
        window_label = QLabel("Time Window")
        self.window_combo = QPushButton("Lifetime")
        self.window_combo.setObjectName("secondary-button")
        
        # Total scans
        self.total_scans_label = self.create_stat_card(
            "Total Scans", "0", "Total number of scans performed"
        )
        stats_layout.addWidget(self.total_scans_label, 0, 0)
        
        # High risk detections
        self.high_risk_label = self.create_stat_card(
            "High Risk", "0", "High risk detections"
        )
        stats_layout.addWidget(self.high_risk_label, 0, 1)
        
        # Critical detections
        self.critical_label = self.create_stat_card(
            "Critical", "0", "Critical risk detections"
        )
        stats_layout.addWidget(self.critical_label, 0, 2)
        
        # Average risk score
        self.avg_risk_label = self.create_stat_card(
            "Avg Risk", "0.0", "Average risk score"
        )
        stats_layout.addWidget(self.avg_risk_label, 1, 0)
        
        # Last scan time
        self.last_scan_label = self.create_stat_card(
            "Last Scan", "Never", "Time of last scan"
        )
        stats_layout.addWidget(self.last_scan_label, 1, 1)
        
        # Detection rate
        self.detection_rate_label = self.create_stat_card(
            "Detection Rate", "0%", "Percentage of risky detections"
        )
        stats_layout.addWidget(self.detection_rate_label, 1, 2)
        
        layout.addWidget(stats_group)
    
    def create_stat_card(self, title, value, tooltip):
        """Create a statistics card"""
        card = QFrame()
        card.setObjectName("stat-card")
        card.setToolTip(tooltip)
        card.setMinimumHeight(100)

        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(16, 16, 16, 16)
        card_layout.setSpacing(8)
        
        # Value
        value_label = QLabel(value)
        value_label.setObjectName("stat-value")
        value_font = QFont()
        value_font.setPointSize(16)
        value_font.setWeight(QFont.Weight.Bold)
        value_label.setFont(value_font)
        value_label.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(value_label)
        
        # Title
        title_label = QLabel(title)
        title_label.setObjectName("stat-title")
        title_font = QFont()
        title_font.setPointSize(12)
        title_font.setWeight(QFont.Weight.Medium)
        title_label.setFont(title_font)
        title_label.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(title_label)
        
        # Store reference to value label for updates
        card.value_label = value_label
        
        return card
    
    def create_recent_activity(self, layout):
        """Create recent activity section"""
        activity_group = QGroupBox("Recent Activity")
        activity_group.setObjectName("activity-group")
        activity_layout = QVBoxLayout(activity_group)
        activity_layout.setSpacing(12)
        activity_layout.setContentsMargins(0, 0, 0, 0)
        
        # Recent scans list
        self.recent_scans_widget = QWidget()
        self.recent_scans_layout = QVBoxLayout(self.recent_scans_widget)
        self.recent_scans_layout.setContentsMargins(0, 0, 0, 0)
        self.recent_scans_layout.setSpacing(8)
        
        # Add placeholder if no recent activity
        self.no_activity_label = QLabel("No recent activity")
        self.no_activity_label.setObjectName("no-activity")
        self.no_activity_label.setAlignment(Qt.AlignCenter)
        self.recent_scans_layout.addWidget(self.no_activity_label)
        
        activity_layout.addWidget(self.recent_scans_widget)
        
        # View all button
        view_all_btn = QPushButton("View All Activity")
        view_all_btn.setObjectName("secondary-button")
        view_all_btn.clicked.connect(lambda: self.switch_to_view("reports"))
        activity_layout.addWidget(view_all_btn)
        
        layout.addWidget(activity_group)
    
    def setup_connections(self):
        """Setup signal connections"""
        # Auto-refresh timer
        self.refresh_timer = QTimer()
        self.refresh_timer.timeout.connect(self.refresh_data)
        self.refresh_timer.start(30000)  # Refresh every 30 seconds
    
    def load_data(self):
        """Load dashboard data"""
        try:
            # Load scan history
            self.scan_history = load_scan_history()
            # Sort by timestamp (newest first) if available
            def _parse_ts(entry):
                ts = entry.get("timestamp", "")
                try:
                    return datetime.fromisoformat(ts.replace('Z', '+00:00'))
                except Exception:
                    return datetime.min
            if self.scan_history:
                self.scan_history.sort(key=_parse_ts, reverse=True)
            
            # Load available reports
            self.reports = get_available_reports()
            
            # Update UI
            self.update_stats()
            self.update_recent_activity()
            
            self.status_widget.set_status("ready", "Dashboard loaded successfully")
            
        except Exception as e:
            self.status_widget.set_status("error", f"Failed to load dashboard data: {str(e)}")
    
    def update_stats(self):
        """Update statistics display"""
        # Prefer scan_history; fall back to reports if history empty
        source_all = self.scan_history if self.scan_history else self.reports
        source = self._filter_by_time_window(source_all)
        if not source:
            # Reset to defaults if no data
            self.total_scans_label.value_label.setText("0")
            self.high_risk_label.value_label.setText("0")
            self.critical_label.value_label.setText("0")
            self.avg_risk_label.value_label.setText("0.0")
            self.last_scan_label.value_label.setText("Never")
            self.detection_rate_label.value_label.setText("0.0%")
            return
        
        # Calculate statistics
        total_scans = len(source)
        high_risk_count = sum(1 for scan in source 
                              if scan.get("risk_score", 0) >= 0.7)
        critical_count = sum(1 for scan in source 
                            if scan.get("risk_score", 0) >= 0.9)
        
        avg_risk = sum(scan.get("risk_score", 0) for scan in source) / total_scans if total_scans > 0 else 0
        
        # Last scan time
        if source:
            last_scan = source[0]
            last_scan_time = last_scan.get("timestamp", "Unknown")
            if isinstance(last_scan_time, str):
                try:
                    # Try to parse and format the timestamp
                    dt = datetime.fromisoformat(last_scan_time.replace('Z', '+00:00'))
                    last_scan_time = dt.strftime("%Y-%m-%d %H:%M")
                except:
                    pass
        else:
            last_scan_time = "Never"
        
        # Detection rate
        risky_scans = sum(1 for scan in source 
                         if scan.get("risk_score", 0) >= 0.5)
        detection_rate = (risky_scans / total_scans * 100) if total_scans > 0 else 0
        
        # Update UI
        self.total_scans_label.value_label.setText(str(total_scans))
        self.high_risk_label.value_label.setText(str(high_risk_count))
        self.critical_label.value_label.setText(str(critical_count))
        self.avg_risk_label.value_label.setText(f"{avg_risk:.1f}")
        self.last_scan_label.value_label.setText(last_scan_time)
        self.detection_rate_label.value_label.setText(f"{detection_rate:.1f}%")
        
        # Update colors based on values
        if high_risk_count > 0:
            self.high_risk_label.value_label.setStyleSheet(f"color: {get_risk_color(0.7)};")
        
        if critical_count > 0:
            self.critical_label.value_label.setStyleSheet(f"color: {get_risk_color(0.9)};")
    
    def update_recent_activity(self):
        """Update recent activity display"""
        # Clear existing items
        while self.recent_scans_layout.count():
            child = self.recent_scans_layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()
        
        # Show recent scans (last 5) using history; fallback to reports
        source_all = self.scan_history if self.scan_history else self.reports
        source = self._filter_by_time_window(source_all)
        recent_scans = source[:5]
        
        if recent_scans:
            self.no_activity_label.hide()
            
            for scan in recent_scans:
                activity_item = self.create_activity_item(scan)
                self.recent_scans_layout.addWidget(activity_item)
        else:
            self.no_activity_label.show()
    
    def create_activity_item(self, scan):
        """Create activity item widget"""
        item_widget = QWidget()
        item_widget.setObjectName("activity-item")
        
        item_layout = QHBoxLayout(item_widget)
        item_layout.setContentsMargins(10, 10, 10, 10)
        
        # Risk indicator
        risk_score = scan.get("risk_score", 0.0)
        risk_indicator = QLabel("●")
        risk_indicator.setStyleSheet(f"color: {get_risk_color(risk_score)}; font-size: 16px;")
        item_layout.addWidget(risk_indicator)
        
        # Scan info
        info_widget = QWidget()
        info_layout = QVBoxLayout(info_widget)
        info_layout.setContentsMargins(0, 0, 0, 0)
        info_layout.setSpacing(2)
        
        # Target
        target = scan.get("target", "Unknown")
        target_label = QLabel(target)
        target_label.setObjectName("activity-target")
        target_label.setWordWrap(True)
        info_layout.addWidget(target_label)
        
        # Details
        scan_type = scan.get("scan_type", "Unknown")
        timestamp = scan.get("timestamp", "Unknown")
        verdict = get_risk_text(risk_score)
        
        details_label = QLabel(f"{scan_type} • {verdict} • {timestamp}")
        details_label.setObjectName("activity-details")
        info_layout.addWidget(details_label)
        
        item_layout.addWidget(info_widget)
        item_layout.setStretch(1, 1)
        
        # Click to open appropriate scan view with target
        def _clicked(_event=None):
            # Normalize type names
            st = (scan_type or "").lower()
            if st == "attachment":
                st = "file"
            self.scan_requested.emit(st, target)
        item_widget.mouseReleaseEvent = _clicked
        
        return item_widget
    
    def request_scan(self, scan_type):
        """Request a scan of specific type"""
        self.scan_requested.emit(scan_type, "")
    
    def quick_scan(self):
        """Perform quick scan from input"""
        input_text = self.quick_input.toPlainText().strip()
        
        if not input_text:
            from gui.gui_utils import show_warning_dialog
            show_warning_dialog(self, "No Input", "Please enter something to scan.")
            return
        
        # Determine scan type based on input
        if input_text.startswith(("http://", "https://")):
            scan_type = "url"
        elif "@" in input_text and "." in input_text:
            scan_type = "email"
        elif os.path.exists(input_text):
            if os.path.isdir(input_text):
                scan_type = "folder"
            else:
                scan_type = "file"
        else:
            scan_type = "url"  # Default to URL scan
        
        self.scan_requested.emit(scan_type, input_text)
        self.quick_input.clear()
    
    def switch_to_view(self, view_name):
        """Switch to a different view"""
        self.navigation_requested.emit(view_name)
    
    def refresh_data(self):
        """Refresh dashboard data"""
        self.load_data()
    
    def showEvent(self, event):
        """Handle show event"""
        super().showEvent(event)
        # Refresh data when dashboard becomes visible
        QTimer.singleShot(500, self.refresh_data)
    
    def _filter_by_time_window(self, items):
        """Filter items by selected time window."""
        if not items:
            return []
        window = self._window_states[self._window_index] if hasattr(self, "_window_states") else "Lifetime"
        if window == "Lifetime":
            return items
        days = 7 if window == "7 days" else 30
        cutoff = datetime.utcnow().timestamp() - (days * 24 * 3600)
        filtered = []
        for it in items:
            ts = it.get("timestamp", "")
            try:
                dt = datetime.fromisoformat(ts.replace('Z', '+00:00'))
                if dt.timestamp() >= cutoff:
                    filtered.append(it)
            except Exception:
                # Keep items with unknown timestamps in Lifetime only
                if window == "Lifetime":
                    filtered.append(it)
        return filtered
