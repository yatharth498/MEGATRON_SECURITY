"""
MEGATRON GUI Theme System
Professional cyber security styling with dark/light modes
Enterprise-grade SOC dashboard design with proper typography hierarchy
"""

from PySide6.QtCore import QObject, Signal
from PySide6.QtWidgets import QApplication


class ThemeManager(QObject):
    """Central theme management for MEGATRON GUI."""
    
    # Typography constants (in points)
    FONT_H1 = 28  # App title
    FONT_H2 = 18  # Section headings
    FONT_H3 = 15  # Sub-headings
    FONT_BODY = 13  # Body text
    FONT_MONO = 12  # Monospace/technical
    
    theme_changed = Signal(str)  # Emitted when theme changes
    
    def __init__(self):
        super().__init__()
        self.current_theme = "dark"
        self.themes = {
            "dark": self._get_dark_theme(),
            "light": self._get_light_theme(),
            "cyberpunk": self._get_cyberpunk_theme()
        }
    
    def apply_theme(self, theme_name: str):
        """Apply a theme to the entire application."""
        if theme_name not in self.themes:
            theme_name = "dark"
        
        self.current_theme = theme_name
        QApplication.instance().setStyleSheet(self.themes[theme_name])
        self.theme_changed.emit(theme_name)

    def set_theme(self, theme_name: str):
        self.apply_theme(theme_name)

    def get_current_theme(self) -> str:
        return self.current_theme
    
    def toggle_theme(self):
        """Toggle between dark and light themes."""
        new_theme = "light" if self.current_theme == "dark" else "dark"
        self.apply_theme(new_theme)
        return new_theme
    
    def _get_dark_theme(self) -> str:
        """Return dark theme stylesheet with enterprise SOC design."""
        return """
        /* ===== DARK THEME - ENTERPRISE SOC DASHBOARD ===== */
        
        QWidget {
            background-color: #0a0a0a;
            color: #e0e0e0;
            font-family: 'Segoe UI', 'Roboto', 'Helvetica Neue', sans-serif;
            font-size: 13pt;
        }
        
        /* ===== MAIN WINDOW ===== */
        QMainWindow {
            background-color: #0a0a0a;
            border: none;
        }
        
        /* ===== TYPOGRAPHY HIERARCHY ===== */
        QLabel#appTitle, QLabel#mainTitle {
            font-size: 28pt;
            font-weight: 900;
            color: #ffffff;
        }
        
        QLabel#sectionHeading, QLabel#viewTitle, QLabel#dashboard-title, 
        QLabel#url-scan-title, QLabel#email-scan-title {
            font-size: 20pt;
            font-weight: 700;
            color: #ffffff;
            margin-bottom: 12px;
        }
        
        QLabel#subHeading, QLabel#cardTitle {
            font-size: 15pt;
            font-weight: 600;
            color: #e0e0e0;
            margin-bottom: 8px;
        }
        
        QLabel#bodyText, QLabel#description, QLabel#url-scan-desc {
            font-size: 13pt;
            font-weight: 400;
            color: #b0b0b0;
        }
        
        /* ===== SIDEBAR ===== */
        QWidget#sidebar {
            background-color: #141414;
            border-right: 2px solid #1a1a1a;
        }
        
        QLabel#sidebarTitle {
            font-size: 20pt;
            font-weight: 900;
            color: #00ff88;
            margin: 16px 0 8px 0;
        }
        
        QLabel#sidebarSubtitle {
            font-size: 12pt;
            font-weight: 500;
            color: #888888;
        }
        
        QPushButton#sidebarButton {
            background-color: #141414;
            color: #b0b0b0;
            border: none;
            padding: 14px 16px;
            text-align: left;
            font-weight: 600;
            font-size: 13pt;
            border-radius: 8px;
            margin: 4px 8px;
            min-height: 44px;
        }
        
        QPushButton#sidebarButton:hover {
            background-color: #1e1e1e;
            color: #ffffff;
        }
        
        QPushButton#sidebarButton:checked {
            background-color: #2a2a2a;
            color: #00ff88;
            border-left: 4px solid #00ff88;
            padding-left: 12px;
        }
        
        /* ===== PRIMARY BUTTONS ===== */
        QPushButton#scanButton {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #00ff88, stop:1 #00cc66);
            color: #000000;
            border: 1px solid #00aa55;
            border-radius: 10px;
            padding: 12px 24px;
            font-weight: 700;
            font-size: 13pt;
            min-width: 150px;
            min-height: 44px;
        }
        
        QPushButton#scanButton:hover {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #22ff99, stop:1 #00dd77);
            border-color: #00cc66;
        }
        
        QPushButton#scanButton:pressed {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #00cc66, stop:1 #00ff88);
        }
        
        /* ===== SECONDARY BUTTONS ===== */
        QPushButton#actionButton, QPushButton#secondary-button {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #2a2a2a, stop:1 #1a1a1a);
            color: #ffffff;
            border: 1px solid #333333;
            border-radius: 8px;
            padding: 10px 20px;
            font-weight: 600;
            font-size: 13pt;
            min-width: 130px;
            min-height: 40px;
        }
        
        QPushButton#actionButton:hover, QPushButton#secondary-button:hover {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #3a3a3a, stop:1 #2a2a2a);
            border-color: #00ff88;
        }
        
        QPushButton#actionButton:pressed, QPushButton#secondary-button:pressed {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #1a1a1a, stop:1 #2a2a2a);
        }
        
        /* ===== DANGER BUTTONS ===== */
        QPushButton#danger-button {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #cc3333, stop:1 #aa2222);
            color: #ffffff;
            border: 1px solid #ff4444;
            border-radius: 8px;
            padding: 10px 20px;
            font-weight: 600;
            font-size: 13pt;
            min-width: 130px;
            min-height: 40px;
        }
        
        QPushButton#danger-button:hover {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #dd4444, stop:1 #bb3333);
            border-color: #ff6666;
        }

        /* ===== TABLE ACTION BUTTON - FIXED SIZE ===== */
        QPushButton#tableActionButton {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #2a2a2a, stop:1 #1a1a1a);
            color: #ffffff;
            border: 1px solid #00ff88;
            border-radius: 4px;
            padding: 2px 6px;
            font-weight: 600;
            font-size: 11pt;
            width: 90px;
            height: 26px;
        }

        QPushButton#tableActionButton:hover {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #3a3a3a, stop:1 #2a2a2a);
            border-color: #00ff88;
            color: #00ff88;
        }

        QPushButton#tableActionButton:pressed {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #1a1a1a, stop:1 #2a2a2a);
            border-color: #00ff88;
        }
        
        /* ===== INPUT FIELDS ===== */
        QLineEdit, QTextEdit, QPlainTextEdit {
            background-color: #1a1a1a;
            color: #e0e0e0;
            border: 1px solid #333333;
            border-radius: 6px;
            padding: 10px 12px;
            font-size: 13pt;
            selection-background-color: #00ff88;
            selection-color: #000000;
            min-height: 36px;
        }
        
        QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus {
            border: 2px solid #00ff88;
            background-color: #222222;
        }
        
        /* ===== COMBO BOXES ===== */
        QComboBox {
            background-color: #1a1a1a;
            color: #e0e0e0;
            border: 1px solid #333333;
            border-radius: 6px;
            padding: 8px 12px;
            font-size: 13pt;
            min-width: 140px;
            min-height: 44px;
        }
        
        QComboBox:hover {
            border: 1px solid #00ff88;
        }
        
        QComboBox:focus {
            border: 2px solid #00ff88;
        }
        
        QComboBox::drop-down {
            border: none;
            width: 20px;
            background-color: transparent;
        }
        
        QComboBox::down-arrow {
            image: none;
            border-left: 5px solid transparent;
            border-right: 5px solid transparent;
            border-top: 5px solid #00ff88;
        }

        /* Dark theme combobox dropdown menu */
        QComboBox QAbstractItemView {
            background-color: #1a1a1a;
            color: #e0e0e0;
            border: 1px solid #333333;
            selection-background-color: #00ff88;
            selection-color: #0a0a0a;
            padding: 4px;
            outline: none;
        }
        QComboBox QAbstractItemView::item {
            padding: 8px;
            min-height: 36px;
            background-color: #1a1a1a;
            font-size: 13pt;
        }
        QComboBox QAbstractItemView::item:hover {
            background-color: #2a2a2a;
            color: #00ff88;
        }
        QComboBox QAbstractItemView::item:selected {
            background-color: #00ff88;
            color: #0a0a0a;
            font-weight: 700;
        }

        /* ===== GENERAL LABEL PADDING ===== */
        QLabel {
            padding: 4px 8px;
        }
        
        /* ===== PROGRESS BARS ===== */
        QProgressBar {
            background-color: #1a1a1a;
            border: 1px solid #333333;
            border-radius: 10px;
            text-align: center;
            color: #ffffff;
            font-weight: 600;
            font-size: 12pt;
            min-height: 28px;
            padding: 2px;
        }
        
        QProgressBar::chunk {
            background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                stop:0 #00ff88, stop:1 #00cc66);
            border-radius: 8px;
        }
        
        /* ===== RISK SCORE PROGRESS BARS ===== */
        QProgressBar#riskProgress {
            border-radius: 12px;
            height: 32px;
            font-size: 13pt;
            font-weight: 700;
            min-height: 32px;
        }
        
        QProgressBar#riskProgress::chunk {
            border-radius: 10px;
        }
        
        /* ===== CARDS / GROUP BOXES ===== */
        QGroupBox {
            background-color: #141414;
            border: 1px solid #333333;
            border-radius: 12px;
            margin-top: 24px;
            padding: 16px;
            padding-top: 24px;
            font-weight: 600;
            font-size: 13pt;
            color: #00ff88;
        }
        
        QGroupBox::title {
            subcontrol-origin: margin;
            left: 20px;
            padding: 0 10px;
            background-color: #141414;
            font-size: 13pt;
            font-weight: 600;
        }
        
        /* ===== RISK CARDS ===== */
        QWidget#riskCard {
            background-color: #1a1a1a;
            border: 2px solid #333333;
            border-radius: 12px;
            padding: 16px;
        }
        
        /* ===== FRAMES ===== */
        QFrame {
            background-color: transparent;
            border: none;
        }
        
        QFrame#separator {
            background-color: #333333;
            max-height: 1px;
        }
        
        /* ===== LIST WIDGETS ===== */
        QListWidget {
            background-color: #1a1a1a;
            color: #e0e0e0;
            border: 1px solid #333333;
            border-radius: 8px;
            outline: none;
            font-size: 13pt;
        }
        
        QListWidget::item {
            padding: 10px 12px;
            border-bottom: 1px solid #252525;
        }
        
        QListWidget::item:selected {
            background-color: #00ff88;
            color: #000000;
            font-weight: 600;
        }
        
        QListWidget::item:hover {
            background-color: #252525;
        }
        
        /* ===== TABLE WIDGETS ===== */
        QTableWidget {
            background-color: #1a1a1a;
            color: #e0e0e0;
            border: 1px solid #333333;
            border-radius: 8px;
            gridline-color: #252525;
            outline: none;
            font-size: 13pt;
        }
        
        QTableWidget#historyTable {
            background-color: #0B0F14;
            alternate-background-color: #111827;
            color: #e0e0e0;
        }
        
        QTableWidget::item {
            padding: 10px;
            font-size: 13pt;
        }
        
        QTableWidget::item:selected {
            background-color: #00ff88;
            color: #000000;
            font-weight: 600;
        }
        
        QHeaderView::section {
            background-color: #252525;
            color: #00ff88;
            padding: 10px;
            border: none;
            border-right: 1px solid #333333;
            font-weight: 700;
            font-size: 13pt;
        }
        
        /* ===== SCROLL BARS ===== */
        QScrollBar:vertical {
            background-color: #1a1a1a;
            width: 14px;
            border-radius: 7px;
        }
        
        QScrollBar::handle:vertical {
            background-color: #444444;
            border-radius: 7px;
            min-height: 24px;
            margin: 2px;
        }
        
        QScrollBar::handle:vertical:hover {
            background-color: #555555;
        }
        
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
            border: none;
            background: none;
        }
        
        /* ===== RISK VERDICT LABELS ===== */
        QLabel#verdictLow {
            background-color: #00aa00;
            color: #ffffff;
            padding: 6px 14px;
            border-radius: 16px;
            font-weight: 700;
            font-size: 12pt;
        }
        
        QLabel#verdictMedium {
            background-color: #ffaa00;
            color: #000000;
            padding: 6px 14px;
            border-radius: 16px;
            font-weight: 700;
            font-size: 12pt;
        }
        
        QLabel#verdictHigh {
            background-color: #ff6600;
            color: #ffffff;
            padding: 6px 14px;
            border-radius: 16px;
            font-weight: 700;
            font-size: 12pt;
        }
        
        QLabel#verdictCritical {
            background-color: #ff0000;
            color: #ffffff;
            padding: 6px 14px;
            border-radius: 16px;
            font-weight: 700;
            font-size: 12pt;
        }
        
        /* ===== MONOSPACE FONTS FOR TECHNICAL DATA ===== */
        QLabel#technicalData, QTextEdit#technicalData {
            font-family: 'Consolas', 'Monaco', 'Courier New', monospace;
            font-size: 12pt;
            background-color: #0f0f0f;
            color: #00ff88;
            padding: 10px;
            border: 1px solid #333333;
            border-radius: 6px;
        }
        
        /* ===== STATUS BAR ===== */
        QStatusBar {
            background-color: #141414;
            color: #808080;
            border-top: 1px solid #1a1a1a;
            font-size: 12pt;
            height: 32px;
        }
        
        QStatusBar QLabel {
            background: transparent;
            padding: 4px 8px;
        }
        """
    
    def _get_light_theme(self) -> str:
        """Return light theme stylesheet with enterprise design."""
        return """
        /* ===== LIGHT THEME - PROFESSIONAL STYLING ===== */
        
        QWidget {
            background-color: #f8f9fa;
            color: #333333;
            font-family: 'Segoe UI', 'Roboto', 'Helvetica Neue', sans-serif;
            font-size: 13pt;
        }
        
        /* ===== MAIN WINDOW ===== */
        QMainWindow {
            background-color: #f8f9fa;
            border: none;
        }
        
        /* ===== TYPOGRAPHY HIERARCHY ===== */
        QLabel#appTitle, QLabel#mainTitle {
            font-size: 28pt;
            font-weight: 900;
            color: #1a1a1a;
        }
        
        QLabel#sectionHeading, QLabel#viewTitle, QLabel#dashboard-title, 
        QLabel#url-scan-title, QLabel#email-scan-title {
            font-size: 20pt;
            font-weight: 700;
            color: #1a1a1a;
            margin-bottom: 12px;
        }
        
        QLabel#subHeading, QLabel#cardTitle {
            font-size: 15pt;
            font-weight: 600;
            color: #333333;
            margin-bottom: 8px;
        }
        
        QLabel#bodyText, QLabel#description, QLabel#url-scan-desc {
            font-size: 13pt;
            font-weight: 400;
            color: #666666;
        }
        
        /* ===== SIDEBAR ===== */
        QWidget#sidebar {
            background-color: #ffffff;
            border-right: 2px solid #e0e0e0;
        }
        
        QLabel#sidebarTitle {
            font-size: 20pt;
            font-weight: 900;
            color: #0066cc;
            margin: 16px 0 8px 0;
        }
        
        QLabel#sidebarSubtitle {
            font-size: 12pt;
            font-weight: 500;
            color: #999999;
        }
        
        QPushButton#sidebarButton {
            background-color: #ffffff;
            color: #666666;
            border: none;
            padding: 14px 16px;
            text-align: left;
            font-weight: 600;
            font-size: 13pt;
            border-radius: 8px;
            margin: 4px 8px;
            min-height: 44px;
        }
        
        QPushButton#sidebarButton:hover {
            background-color: #f0f0f0;
            color: #333333;
        }
        
        QPushButton#sidebarButton:checked {
            background-color: #e8f5e8;
            color: #0066cc;
            border-left: 4px solid #0066cc;
            padding-left: 12px;
        }
        
        /* ===== PRIMARY BUTTONS ===== */
        QPushButton#scanButton {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #0066cc, stop:1 #004499);
            color: #ffffff;
            border: 1px solid #003388;
            border-radius: 10px;
            padding: 12px 24px;
            font-weight: 700;
            font-size: 13pt;
            min-width: 150px;
            min-height: 44px;
        }
        
        QPushButton#scanButton:hover {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #0077dd, stop:1 #0055aa);
            border-color: #004499;
        }
        
        QPushButton#scanButton:pressed {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #004499, stop:1 #0066cc);
        }
        
        /* ===== SECONDARY BUTTONS ===== */
        QPushButton#actionButton, QPushButton#secondary-button {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #ffffff, stop:1 #f0f0f0);
            color: #333333;
            border: 1px solid #cccccc;
            border-radius: 8px;
            padding: 10px 20px;
            font-weight: 600;
            font-size: 13pt;
            min-width: 130px;
            min-height: 40px;
        }
        
        QPushButton#actionButton:hover, QPushButton#secondary-button:hover {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #ffffff, stop:1 #e8e8e8);
            border-color: #0066cc;
        }
        
        QPushButton#actionButton:pressed, QPushButton#secondary-button:pressed {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #f0f0f0, stop:1 #ffffff);
        }
        
        /* ===== DANGER BUTTONS ===== */
        QPushButton#danger-button {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #dd3333, stop:1 #bb2222);
            color: #ffffff;
            border: 1px solid #ff4444;
            border-radius: 8px;
            padding: 10px 20px;
            font-weight: 600;
            font-size: 13pt;
            min-width: 130px;
            min-height: 40px;
        }
        
        QPushButton#danger-button:hover {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #ee4444, stop:1 #cc3333);
            border-color: #ff6666;
        }

        /* ===== TABLE ACTION BUTTON - FIXED SIZE ===== */
        QPushButton#tableActionButton {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #ffffff, stop:1 #f0f0f0);
            color: #0066cc;
            border: 1px solid #0066cc;
            border-radius: 4px;
            padding: 2px 6px;
            font-weight: 600;
            font-size: 11pt;
            width: 90px;
            height: 26px;
        }

        QPushButton#tableActionButton:hover {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #e8f2ff, stop:1 #ffffff);
            border-color: #0055aa;
            color: #0055aa;
        }

        QPushButton#tableActionButton:pressed {
            background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                stop:0 #f0f0f0, stop:1 #ffffff);
            border-color: #0066cc;
        }
        
        /* ===== INPUT FIELDS ===== */
        QLineEdit, QTextEdit, QPlainTextEdit {
            background-color: #ffffff;
            color: #333333;
            border: 1px solid #cccccc;
            border-radius: 6px;
            padding: 10px 12px;
            font-size: 13pt;
            selection-background-color: #0066cc;
            selection-color: #ffffff;
            min-height: 36px;
        }
        
        QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus {
            border: 2px solid #0066cc;
            background-color: #ffffff;
        }
        
        /* ===== COMBO BOXES ===== */
        QComboBox {
            background-color: #ffffff;
            color: #333333;
            border: 1px solid #cccccc;
            border-radius: 6px;
            padding: 8px 12px;
            font-size: 13pt;
            min-width: 140px;
            min-height: 44px;
        }
        
        QComboBox:hover {
            border: 1px solid #0066cc;
        }
        
        QComboBox:focus {
            border: 2px solid #0066cc;
        }
        
        QComboBox::drop-down {
            border: none;
            width: 20px;
            background-color: transparent;
        }
        
        QComboBox::down-arrow {
            image: none;
            border-left: 5px solid transparent;
            border-right: 5px solid transparent;
            border-top: 5px solid #0066cc;
        }

        /* Light theme combobox dropdown menu */
        QComboBox QAbstractItemView {
            background-color: #ffffff;
            color: #333333;
            border: 1px solid #cccccc;
            selection-background-color: #0066cc;
            selection-color: #ffffff;
            padding: 4px;
            outline: none;
        }
        QComboBox QAbstractItemView::item {
            padding: 8px;
            min-height: 36px;
            background-color: #ffffff;
            font-size: 13pt;
        }
        QComboBox QAbstractItemView::item:hover {
            background-color: #f0f0f0;
            color: #0066cc;
        }
        QComboBox QAbstractItemView::item:selected {
            background-color: #0066cc;
            color: #ffffff;
            font-weight: 700;
        }

        /* ===== GENERAL LABEL PADDING ===== */
        QLabel {
            padding: 4px 8px;
        }
        
        /* ===== PROGRESS BARS ===== */
        QProgressBar {
            background-color: #e0e0e0;
            border: 1px solid #cccccc;
            border-radius: 10px;
            text-align: center;
            color: #333333;
            font-weight: 600;
            font-size: 12pt;
            min-height: 28px;
            padding: 2px;
        }
        
        QProgressBar::chunk {
            background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                stop:0 #0066cc, stop:1 #004499);
            border-radius: 8px;
        }
        
        /* ===== RISK SCORE PROGRESS BARS ===== */
        QProgressBar#riskProgress {
            border-radius: 12px;
            height: 32px;
            font-size: 13pt;
            font-weight: 700;
            min-height: 32px;
        }
        
        QProgressBar#riskProgress::chunk {
            border-radius: 10px;
        }
        
        /* ===== CARDS / GROUP BOXES ===== */
        QGroupBox {
            background-color: #ffffff;
            border: 1px solid #e0e0e0;
            border-radius: 12px;
            margin-top: 24px;
            padding: 16px;
            padding-top: 24px;
            font-weight: 600;
            font-size: 13pt;
            color: #0066cc;
        }
        
        QGroupBox::title {
            subcontrol-origin: margin;
            left: 20px;
            padding: 0 10px;
            background-color: #ffffff;
            font-size: 13pt;
            font-weight: 600;
        }
        
        /* ===== RISK CARDS ===== */
        QWidget#riskCard {
            background-color: #ffffff;
            border: 2px solid #e0e0e0;
            border-radius: 12px;
            padding: 16px;
        }
        
        /* ===== FRAMES ===== */
        QFrame {
            background-color: transparent;
            border: none;
        }
        
        QFrame#separator {
            background-color: #cccccc;
            max-height: 1px;
        }
        
        /* ===== LIST WIDGETS ===== */
        QListWidget {
            background-color: #ffffff;
            color: #333333;
            border: 1px solid #cccccc;
            border-radius: 8px;
            outline: none;
            font-size: 13pt;
        }
        
        QListWidget::item {
            padding: 10px 12px;
            border-bottom: 1px solid #f0f0f0;
        }
        
        QListWidget::item:selected {
            background-color: #0066cc;
            color: #ffffff;
            font-weight: 600;
        }
        
        QListWidget::item:hover {
            background-color: #f8f8f8;
        }
        
        /* ===== TABLE WIDGETS ===== */
        QTableWidget {
            background-color: #ffffff;
            color: #333333;
            border: 1px solid #cccccc;
            border-radius: 8px;
            gridline-color: #f0f0f0;
            outline: none;
            font-size: 13pt;
        }
        
        QTableWidget::item {
            padding: 10px;
            font-size: 13pt;
        }
        
        QTableWidget::item:selected {
            background-color: #0066cc;
            color: #ffffff;
            font-weight: 600;
        }
        
        QHeaderView::section {
            background-color: #f8f8f8;
            color: #0066cc;
            padding: 10px;
            border: none;
            border-right: 1px solid #e0e0e0;
            font-weight: 700;
            font-size: 13pt;
        }
        
        /* ===== SCROLL BARS ===== */
        QScrollBar:vertical {
            background-color: #f0f0f0;
            width: 14px;
            border-radius: 7px;
        }
        
        QScrollBar::handle:vertical {
            background-color: #cccccc;
            border-radius: 7px;
            min-height: 24px;
            margin: 2px;
        }
        
        QScrollBar::handle:vertical:hover {
            background-color: #aaaaaa;
        }
        
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
            border: none;
            background: none;
        }
        
        /* ===== RISK VERDICT LABELS ===== */
        QLabel#verdictLow {
            background-color: #00aa00;
            color: #ffffff;
            padding: 6px 14px;
            border-radius: 16px;
            font-weight: 700;
            font-size: 12pt;
        }
        
        QLabel#verdictMedium {
            background-color: #ffaa00;
            color: #000000;
            padding: 6px 14px;
            border-radius: 16px;
            font-weight: 700;
            font-size: 12pt;
        }
        
        QLabel#verdictHigh {
            background-color: #ff6600;
            color: #ffffff;
            padding: 6px 14px;
            border-radius: 16px;
            font-weight: 700;
            font-size: 12pt;
        }
        
        QLabel#verdictCritical {
            background-color: #ff0000;
            color: #ffffff;
            padding: 6px 14px;
            border-radius: 16px;
            font-weight: 700;
            font-size: 12pt;
        }
        
        /* ===== MONOSPACE FONTS FOR TECHNICAL DATA ===== */
        QLabel#technicalData, QTextEdit#technicalData {
            font-family: 'Consolas', 'Monaco', 'Courier New', monospace;
            font-size: 12pt;
            background-color: #f8f8f8;
            color: #0066cc;
            padding: 10px;
            border: 1px solid #cccccc;
            border-radius: 6px;
        }
        
        /* ===== STATUS BAR ===== */
        QStatusBar {
            background-color: #ffffff;
            color: #666666;
            border-top: 1px solid #e0e0e0;
            font-size: 12pt;
            height: 32px;
        }
        
        QStatusBar QLabel {
            background: transparent;
            padding: 4px 8px;
        }
        """

    def _get_cyberpunk_theme(self) -> str:
        """Return Cyberpunk/Neon theme stylesheet."""
        return """
        /* ===== CYBERPUNK / NEON THEME ===== */
        /* Global palette */
        /* background: #0a0a0a (dark); panel: #111827; border: #00E5FF;
           accent_primary: #00FF9C; accent_secondary: #8B5CF6;
           warning: #FACC15; high: #FB923C; critical: #EF4444;
           text_primary: #E5E7EB; text_muted: #9CA3AF */

        QWidget {
            background-color: #0a0a0a;
            color: #E5E7EB;
            font-family: 'Segoe UI', 'Roboto', 'Consolas', monospace;
            font-size: 13pt;
        }

        QMainWindow {
            background-color: #0a0a0a;
            border: 1px solid #00E5FF;
        }

        /* ===== CYBERPUNK TYPOGRAPHY HIERARCHY ===== */
        QLabel#appTitle, QLabel#mainTitle {
            font-size: 28pt;
            font-weight: 900;
            color: #00E5FF;
        }

        QLabel#sectionHeading, QLabel#viewTitle, QLabel#dashboard-title, 
        QLabel#url-scan-title, QLabel#email-scan-title, QLabel#view-header {
            font-size: 20pt;
            font-weight: 700;
            color: #00E5FF;
            margin-bottom: 12px;
        }

        QLabel#subHeading, QLabel#cardTitle {
            font-size: 15pt;
            font-weight: 600;
            color: #8B5CF6;
            margin-bottom: 8px;
        }

        QLabel#bodyText, QLabel#description, QLabel#url-scan-desc {
            font-size: 13pt;
            font-weight: 400;
            color: #E5E7EB;
        }

        /* General QLabel padding to prevent text touching borders */
        QLabel {
            padding: 6px 10px;
        }

        /* Sidebar */
        QWidget#sidebar {
            background-color: #0a0a0a;
            border-right: 1px solid #00E5FF;
        }
        QPushButton#sidebarButton {
            background-color: #0a0a0a;
            color: #9CA3AF;
            border: none;
            padding: 12px 16px;
            text-align: left;
            font-weight: 600;
            border-radius: 6px;
            margin: 2px 8px;
            font-size: 13pt;
        }
        QPushButton#sidebarButton:hover {
            color: #E5E7EB;
            border-left: 3px solid #00E5FF;
        }
        QPushButton#sidebarButton:checked {
            color: #00FF9C;
            border-left: 4px solid #00E5FF;
            box-shadow: 0 0 6px #00E5FF;
        }

        /* Panels and group boxes */
        QFrame#contentFrame, QGroupBox {
            background-color: #111827;
            border: 1px solid #00E5FF;
            border-radius: 10px;
            color: #E5E7EB;
            margin-top: 25px;
            padding: 16px;
        }
        QGroupBox::title {
            subcontrol-origin: margin;
            left: 10px;
            padding: 0 8px;
            color: #00E5FF;
            background-color: transparent;
            font-weight: 700;
            font-size: 13pt;
        }

        /* File selection area with proper padding */
        QFrame#file-selection-area {
            background-color: #111827;
            border: 1px solid #00E5FF;
            border-radius: 10px;
            padding: 24px;
        }

        /* Headers and titles */
        QLabel#viewTitle, QLabel#dashboard-title, QLabel#view-header, QLabel#email-scan-title, QLabel#url-scan-title {
            color: #00E5FF;
            font-weight: 900;
            font-size: 20pt;
            padding-bottom: 6px;
            margin-bottom: 10px;
            border-bottom: 2px solid #00E5FF;
        }
        QWidget#dashboard-header {
            background-color: transparent;
            border-bottom: 1px solid #00E5FF;
            padding-bottom: 6px;
            margin-bottom: 8px;
        }
        QLabel#subheading {
            color: #8B5CF6;
            font-weight: 800;
            font-size: 13pt;
            padding-bottom: 4px;
            margin-bottom: 8px;
            border-bottom: 1px solid #00E5FF;
        }
        QLabel#cardTitle {
            color: #00E5FF;
            font-weight: 800;
            font-size: 13pt;
            margin-bottom: 6px;
        }
        QLabel#errorTitle {
            color: #EF4444;
            font-weight: 900;
            font-size: 14pt;
            padding-bottom: 4px;
            border-bottom: 2px solid #EF4444;
        }

        /* Summary and numeric emphasis */
        QLabel#riskScore, QLabel#value, QLabel#status-text {
            color: #00FF9C;
            font-weight: 700;
        }

        /* Buttons */
        QPushButton#scanButton {
            background-color: #0a0a0a;
            color: #00FF9C;
            border: 1px solid #00E5FF;
            border-radius: 6px;
            padding: 10px 20px;
            font-weight: 800;
            min-width: 150px;
            min-height: 44px;
            font-size: 13pt;
        }
        QPushButton#scanButton:hover {
            box-shadow: 0 0 8px #00E5FF;
            border-color: #00E5FF;
        }
        QPushButton#scanButton:pressed {
            background-color: #111827;
            border-color: #00FF9C;
            color: #00FF9C;
        }
        QPushButton#actionButton {
            background-color: #0a0a0a;
            color: #00FF9C;
            border: 1px solid #00E5FF;
            border-radius: 6px;
            padding: 8px 16px;
            font-weight: 700;
            min-width: 130px;
            min-height: 40px;
            font-size: 13pt;
        }
        QPushButton#actionButton:hover {
            box-shadow: 0 0 8px #00E5FF;
            border-color: #00E5FF;
        }
        QPushButton#actionButton:pressed {
            background-color: #111827;
            border-color: #00FF9C;
            color: #00FF9C;
        }
        QPushButton#primary-button {
            background-color: #0a0a0a;
            color: #00FF9C;
            border: 1px solid #00E5FF;
            border-radius: 6px;
            padding: 8px 16px;
            font-weight: 800;
            min-width: 130px;
            min-height: 40px;
            font-size: 13pt;
        }
        QPushButton#primary-button:hover {
            box-shadow: 0 0 8px #00E5FF;
            border-color: #00E5FF;
        }
        QPushButton#primary-button:pressed {
            background-color: #111827;
            border-color: #00FF9C;
            color: #00FF9C;
        }
        QPushButton#secondary-button {
            background-color: #0a0a0a;
            color: #9CA3AF;
            border: 1px solid #00E5FF;
            border-radius: 6px;
            padding: 8px 16px;
            font-weight: 700;
            min-width: 130px;
            min-height: 40px;
            font-size: 13pt;
        }
        QPushButton#secondary-button:hover {
            color: #E5E7EB;
            box-shadow: 0 0 8px #00E5FF;
            border-color: #00E5FF;
        }
        QPushButton#secondary-button:pressed {
            background-color: #111827;
            color: #00E5FF;
            border-color: #00E5FF;
        }
        QPushButton#danger-button {
            background-color: #0a0a0a;
            color: #EF4444;
            border: 1px solid #EF4444;
            border-radius: 6px;
            padding: 8px 16px;
            font-weight: 800;
            min-width: 130px;
            min-height: 40px;
            font-size: 13pt;
        }
        QPushButton#danger-button:hover {
            box-shadow: 0 0 8px #EF4444;
            border-color: #EF4444;
            color: #EF4444;
        }
        QPushButton#danger-button:pressed {
            background-color: #111827;
            border-color: #FB923C;
            color: #FB923C;
        }

        /* ===== TABLE ACTION BUTTON - FIXED SIZE ===== */
        QPushButton#tableActionButton {
            background-color: #0a0a0a;
            color: #00FF9C;
            border: 1px solid #00E5FF;
            border-radius: 4px;
            padding: 2px 6px;
            font-weight: 700;
            font-size: 11pt;
            width: 90px;
            height: 26px;
        }

        QPushButton#tableActionButton:hover {
            box-shadow: 0 0 8px #00E5FF;
            border-color: #00FF9C;
            color: #00FF9C;
        }

        QPushButton#tableActionButton:pressed {
            background-color: #111827;
            border-color: #00FF9C;
            color: #00FF9C;
        }

        QPushButton#example-button {
            background-color: #0a0a0a;
            color: #E5E7EB;
            border: 1px solid #00E5FF;
            border-radius: 16px;
            padding: 6px 12px;
            font-weight: 700;
            font-size: 13pt;
        }
        QPushButton#example-button:hover {
            color: #00FF9C;
            border-color: #00E5FF;
        }
        QPushButton#example-button:pressed {
            background-color: #111827;
            color: #00FF9C;
            border-color: #00FF9C;
        }

        /* Tables */
        QTableWidget {
            background-color: #111827;
            color: #E5E7EB;
            gridline-color: #00E5FF;
            border: 1px solid #00E5FF;
            border-radius: 6px;
            selection-background-color: #00E5FF;
            selection-color: #0a0a0a;
        }
        /* Report table: enforce deep black + dark gray alternation */
        QTableWidget#historyTable {
            background-color: #0a0a0a;
            alternate-background-color: #111827;
            color: #E5E7EB;
        }
        QHeaderView::section {
            background-color: #0a0a0a;
            color: #00E5FF;
            border-bottom: 2px solid #00E5FF;
            padding: 6px;
            font-weight: 700;
            font-size: 13pt;
        }
        QTableWidget::item {
            padding: 6px;
        }
        QTableWidget::item:selected {
            background-color: #00E5FF;
            color: #0a0a0a;
        }

        /* Alternate row shading (default for other tables) */
        QTableWidget {
            alternate-background-color: #111827;
        }

        /* Verdict-based emphasis (labels) */
        QLabel#verdictLow {
            color: #00FF9C;
        }
        QLabel#verdictMedium {
            color: #FACC15;
        }
        QLabel#verdictHigh {
            color: #FB923C;
            text-shadow: 0 0 4px #FB923C;
        }
        QLabel#verdictCritical {
            color: #EF4444;
            text-shadow: 0 0 6px #EF4444;
            border-bottom: 2px solid #EF4444;
        }

        /* Status bar */
        QStatusBar {
            background-color: #0a0a0a;
            color: #9CA3AF;
            border-top: 1px solid #00E5FF;
        }
        QStatusBar QLabel {
            background: transparent;
        }

        /* Inputs */
        QLineEdit, QTextEdit {
            background-color: #0a0a0a;
            color: #E5E7EB;
            border: 1px solid #00E5FF;
            border-radius: 6px;
            selection-background-color: #8B5CF6;
            selection-color: #0a0a0a;
            min-height: 44px;
            padding: 6px;
            font-size: 13pt;
        }
        QLineEdit:focus, QTextEdit:focus {
            border: 2px solid #00FF9C;
        }

        /* Loading and progress */
        QLabel#progressLabel {
            color: #9CA3AF;
            font-size: 13pt;
        }
        QProgressBar {
            background-color: #0a0a0a;
            border: 1px solid #00E5FF;
            border-radius: 6px;
            color: #00FF9C;
            text-align: center;
            min-height: 28px;
            font-weight: 700;
            font-size: 13pt;
        }
        QProgressBar::chunk {
            background-color: #8B5CF6;
            border-radius: 4px;
        }

        /* ComboBox Dropdown Fix */
        QComboBox {
            background-color: #0a0a0a;
            color: #E5E7EB;
            border: 1px solid #00E5FF;
            border-radius: 6px;
            padding: 6px;
            min-height: 44px;
            font-size: 13pt;
        }
        QComboBox:hover {
            border: 1px solid #00FF9C;
        }
        QComboBox:focus {
            border: 2px solid #00FF9C;
        }
        QComboBox::drop-down {
            border: none;
            width: 20px;
            background-color: transparent;
        }
        QComboBox::down-arrow {
            image: none;
            border: none;
        }
        QComboBox QAbstractItemView {
            background-color: #111827;
            color: #E5E7EB;
            border: 1px solid #00E5FF;
            selection-background-color: #00FF9C;
            selection-color: #0a0a0a;
            padding: 4px;
            outline: none;
        }
        QComboBox QAbstractItemView::item {
            padding: 8px;
            min-height: 36px;
            background-color: #111827;
            font-size: 13pt;
        }
        QComboBox QAbstractItemView::item:hover {
            background-color: #1a2038;
            color: #00FF9C;
        }
        QComboBox QAbstractItemView::item:selected {
            background-color: #00FF9C;
            color: #0a0a0a;
            font-weight: 700;
        }
        """
