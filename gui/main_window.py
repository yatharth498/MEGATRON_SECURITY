"""
MEGATRON GUI - Main Window
Central application window with sidebar navigation and stacked views
"""

from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, 
    QStackedWidget, QStatusBar, QLabel, QFrame
)
from PySide6.QtCore import Qt, Signal, QTimer
from PySide6.QtGui import QFont, QIcon
from PySide6.QtWidgets import QApplication

from gui.sidebar import Sidebar
from gui.dashboard import DashboardView
from gui.url_scan import URLScanView, URLScanWorker
from gui.email_scan import EmailScanView, EmailScanWorker
from gui.file_scan import FileScanView, FileScanWorker
from gui.folder_scan import FolderScanView, FolderScanWorker
from gui.reports_view import ReportsView
from gui.settings import SettingsWidget
from gui.gui_utils import show_info_dialog, ScanResultDialog, ClipboardScanWorker


class MegatronMainWindow(QMainWindow):
    """Main application window for MEGATRON GUI."""
    
    def __init__(self, style_manager=None, monospace_font=None):
        super().__init__()
        self.setWindowTitle("MEGATRON - Phishing Detection & Risk Scoring")
        self.setMinimumSize(1300, 850)
        self.resize(1500, 950)
        
        # Store style manager and font
        self.style_manager = style_manager
        self.monospace_font = monospace_font or QFont("Consolas", 12)
        
        # Central theme and styling
        self.setWindowFlags(Qt.WindowType.Window)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        
        self._setup_ui()
        self._connect_signals()
        
        # Initialize with dashboard
        self.sidebar.set_active_button("dashboard")
        self.stacked_widget.setCurrentWidget(self.dashboard_view)
        
        # Status bar message timer
        self.status_timer = QTimer()
        self.status_timer.timeout.connect(self._clear_status_message)
    
    def _setup_ui(self):
        """Setup the main window UI."""
        # Central widget and main layout
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        main_layout = QHBoxLayout(central_widget)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        
        # Create sidebar
        self.sidebar = Sidebar()
        self.sidebar.setObjectName("sidebar")
        self.sidebar.setFixedWidth(240)
        
        # Create stacked widget for main content
        self.stacked_widget = QStackedWidget()
        self.stacked_widget.setObjectName("mainContent")
        
        # Create all views
        self.dashboard_view = DashboardView()
        self.url_scan_view = URLScanView()
        self.email_scan_view = EmailScanView()
        self.file_scan_view = FileScanView()
        self.folder_scan_view = FolderScanView()
        self.reports_view = ReportsView()
        self.settings_view = SettingsWidget(self.style_manager, self.monospace_font)
        
        # Add views to stacked widget
        self.stacked_widget.addWidget(self.dashboard_view)
        self.stacked_widget.addWidget(self.url_scan_view)
        self.stacked_widget.addWidget(self.email_scan_view)
        self.stacked_widget.addWidget(self.file_scan_view)
        self.stacked_widget.addWidget(self.folder_scan_view)
        self.stacked_widget.addWidget(self.reports_view)
        self.stacked_widget.addWidget(self.settings_view)
        
        # Add widgets to main layout
        main_layout.addWidget(self.sidebar)
        main_layout.addWidget(self.stacked_widget)
        
        # Setup status bar
        self._setup_status_bar()
    
    def _setup_status_bar(self):
        """Setup the status bar."""
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        
        # Add permanent widgets to status bar
        self.status_label = QLabel("Ready")
        self.status_label.setObjectName("statusLabel")
        self.status_bar.addWidget(self.status_label)
        
        # Add version info
        version_label = QLabel("v3.1.0")
        version_label.setObjectName("versionLabel")
        self.status_bar.addPermanentWidget(version_label)
    
    def _connect_signals(self):
        """Connect signals between components."""
        # Sidebar navigation
        self.sidebar.navigation_requested.connect(self._handle_navigation)
        
        # View status updates
        self.dashboard_view.status_message.connect(self._show_status_message)
        self.url_scan_view.status_message.connect(self._show_status_message)
        self.email_scan_view.status_message.connect(self._show_status_message)
        self.file_scan_view.status_message.connect(self._show_status_message)
        self.folder_scan_view.status_message.connect(self._show_status_message)
        self.reports_view.status_message.connect(self._show_status_message)
        self.settings_view.status_message.connect(self._show_status_message)
        
        # Settings theme changes
        self.settings_view.theme_changed.connect(self._handle_theme_change)

        # Dashboard quick scan requests
        self.dashboard_view.scan_requested.connect(self._handle_dashboard_scan)
        # Dashboard navigation requests (e.g., View Reports)
        self.dashboard_view.navigation_requested.connect(self._handle_navigation)

    def _handle_dashboard_scan(self, scan_type: str, target: str):
        """Handle scan requests from the dashboard."""
        if scan_type == "clipboard":
            self._start_clipboard_scan()
        else:
            # Switch to the appropriate view
            self._handle_navigation(f"{scan_type}_scan")
            
            # If a target is provided, pass it to the view
            if target:
                view = getattr(self, f"{scan_type}_scan_view", None)
                if view and hasattr(view, 'set_target_and_scan'):
                    # Use a QTimer to ensure the view is visible before setting the target
                    QTimer.singleShot(100, lambda: view.set_target_and_scan(target))

    def _start_clipboard_scan(self):
        """Starts the clipboard scanning process."""
        try:
            clipboard_text = QApplication.clipboard().text()
            if not clipboard_text:
                show_info_dialog(self, "Clipboard Empty", "The clipboard is empty. Nothing to scan.")
                return

            self._show_status_message("Scanning clipboard content...", timeout=0)
            
            self.clipboard_worker = ClipboardScanWorker(clipboard_text)
            self.clipboard_worker.scan_completed.connect(self._show_clipboard_scan_result)
            self.clipboard_worker.scan_error.connect(lambda msg: self._show_status_message(f"Error: {msg}", 5000))
            self.clipboard_worker.start()

        except Exception as e:
            self._show_status_message(f"Failed to start clipboard scan: {e}", 5000)

    def _show_clipboard_scan_result(self, result: dict):
        """Displays the result of a clipboard scan in a dialog."""
        if not result:
            show_info_dialog(self, "Scan Failed", "Could not analyze the clipboard content.")
            self._clear_status_message()
            return

        self._show_status_message("Clipboard scan complete.", 3000)
        
        # Create and show result dialog
        dialog = ScanResultDialog(result, self)
        dialog.exec()
        
        # Refresh dashboard data
        self.dashboard_view.refresh_data()

    
    def _handle_navigation(self, target: str):
        """Handle navigation requests from sidebar."""
        # Map navigation targets to views
        view_map = {
            "dashboard": self.dashboard_view,
            "url_scan": self.url_scan_view,
            "email_scan": self.email_scan_view,
            "file_scan": self.file_scan_view,
            "folder_scan": self.folder_scan_view,
            "reports": self.reports_view,
            "settings": self.settings_view
        }
        
        target_view = view_map.get(target)
        if target_view:
            self.stacked_widget.setCurrentWidget(target_view)
            self._show_status_message(f"Switched to {target.replace('_', ' ').title()}")
            
            # Update sidebar active button
            self.sidebar.set_active_button(target)
    
    def _show_status_message(self, message: str, timeout: int = 3000):
        """Show a status message."""
        self.status_label.setText(message)
        if timeout > 0:
            self.status_timer.start(timeout)
    
    def _clear_status_message(self):
        """Clear the status message."""
        self.status_label.setText("Ready")
        self.status_timer.stop()
    
    def _handle_theme_change(self, theme_name: str):
        """Handle theme change from settings."""
        self._show_status_message(f"Theme changed to {theme_name.title()}", 2000)
    
    def closeEvent(self, event):
        """Handle window close event."""
        # Stop any running scans
        for view in [
            self.url_scan_view, self.email_scan_view, 
            self.file_scan_view, self.folder_scan_view
        ]:
            if hasattr(view, 'stop_scan'):
                view.stop_scan()
        
        # Stop clipboard worker if running
        if hasattr(self, 'clipboard_worker') and self.clipboard_worker and self.clipboard_worker.isRunning():
            try:
                self.clipboard_worker.quit()
                self.clipboard_worker.wait()
            except Exception:
                pass
        
        event.accept()
    
    def showEvent(self, event):
        """Handle window show event."""
        super().showEvent(event)
        # Center window on screen
        screen = self.screen()
        if screen:
            screen_geometry = screen.availableGeometry()
            x = (screen_geometry.width() - self.width()) // 2
            y = (screen_geometry.height() - self.height()) // 2
            self.move(x, y)
