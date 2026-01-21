"""
MEGATRON GUI - Navigation Sidebar
Professional sidebar with navigation buttons and branding
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, 
    QLabel, QFrame, QSpacerItem, QSizePolicy
)
from PySide6.QtCore import Qt, Signal, QSize
from PySide6.QtGui import QFont, QIcon


class Sidebar(QWidget):
    """Navigation sidebar for MEGATRON GUI."""
    
    navigation_requested = Signal(str)  # Emitted when navigation is requested
    
    def __init__(self):
        super().__init__()
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setObjectName("sidebar")
        self.active_button = None
        self.buttons = {}
        
        self._setup_ui()
        self._connect_signals()
    
    def _setup_ui(self):
        """Setup the sidebar UI."""
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        
        # Header section with branding
        self._setup_header(main_layout)
        
        # Navigation buttons section
        self._setup_navigation(main_layout)
        
        # Footer section
        self._setup_footer(main_layout)
    
    def _setup_header(self, layout: QVBoxLayout):
        """Setup sidebar header with branding."""
        header_widget = QWidget()
        header_widget.setObjectName("sidebarHeader")
        header_layout = QVBoxLayout(header_widget)
        header_layout.setContentsMargins(20, 24, 20, 24)
        header_layout.setSpacing(12)
        
        # Logo/Title
        title_label = QLabel("MEGATRON")
        title_label.setObjectName("sidebarTitle")
        title_font = QFont()
        title_font.setPointSize(18)
        title_font.setWeight(QFont.Weight.Black)
        title_font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, 1)
        title_label.setFont(title_font)
        title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        # Subtitle
        subtitle_label = QLabel("Phishing Detection")
        subtitle_label.setObjectName("sidebarSubtitle")
        subtitle_font = QFont()
        subtitle_font.setPointSize(11)
        subtitle_font.setWeight(QFont.Weight.Medium)
        subtitle_label.setFont(subtitle_font)
        subtitle_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        # Version
        version_label = QLabel("v3.1.0")
        version_label.setObjectName("sidebarVersion")
        version_font = QFont()
        version_font.setPointSize(10)
        version_font.setWeight(QFont.Weight.Normal)
        version_label.setFont(version_font)
        version_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        header_layout.addWidget(title_label)
        header_layout.addWidget(subtitle_label)
        header_layout.addWidget(version_label)
        
        # Add separator line
        separator = QFrame()
        separator.setFrameShape(QFrame.Shape.HLine)
        separator.setObjectName("sidebarSeparator")
        header_layout.addWidget(separator)
        
        layout.addWidget(header_widget)
    
    def _setup_navigation(self, layout: QVBoxLayout):
        """Setup navigation buttons."""
        nav_widget = QWidget()
        nav_layout = QVBoxLayout(nav_widget)
        nav_layout.setContentsMargins(12, 12, 12, 12)
        nav_layout.setSpacing(8)
        
        # Navigation buttons configuration
        nav_items = [
            ("dashboard", "📊 Dashboard", "Main dashboard with statistics"),
            ("url_scan", "🔗 URL Scan", "Scan URLs for phishing threats"),
            ("email_scan", "📧 Email Scan", "Analyze email files for threats"),
            ("file_scan", "📎 File Scan", "Scan attachments and files"),
            ("folder_scan", "📁 Folder Scan", "Batch scan entire folders"),
            ("reports", "📋 Reports", "View scan history and reports"),
        ]
        
        for item_id, text, tooltip in nav_items:
            button = QPushButton(text)
            button.setObjectName("sidebarButton")
            button.setToolTip(tooltip)
            button.setCheckable(True)
            button.setMinimumHeight(46)
            
            # Store button reference
            self.buttons[item_id] = button
            
            nav_layout.addWidget(button)
        
        # Add stretch to push buttons to top
        nav_layout.addStretch()
        
        layout.addWidget(nav_widget)
    
    def _setup_footer(self, layout: QVBoxLayout):
        """Setup sidebar footer."""
        footer_widget = QWidget()
        footer_layout = QVBoxLayout(footer_widget)
        footer_layout.setContentsMargins(12, 12, 12, 20)
        footer_layout.setSpacing(8)
        
        # Settings button (always at bottom)
        settings_button = QPushButton("⚙️ Settings")
        settings_button.setObjectName("sidebarButton")
        settings_button.setToolTip("Application settings and preferences")
        settings_button.setCheckable(True)
        settings_button.setMinimumHeight(46)
        self.buttons["settings"] = settings_button
        
        footer_layout.addWidget(settings_button)
        
        layout.addWidget(footer_widget)
    
    def _connect_signals(self):
        """Connect button signals."""
        for item_id, button in self.buttons.items():
            button.clicked.connect(lambda checked, target=item_id: self._handle_navigation(target))
    
    def _handle_navigation(self, target: str):
        """Handle navigation button clicks."""
        # Uncheck all buttons except the clicked one
        for item_id, button in self.buttons.items():
            if item_id != target:
                button.setChecked(False)
        
        # Set active button
        self.active_button = target
        self.buttons[target].setChecked(True)
        
        # Emit navigation signal
        self.navigation_requested.emit(target)
    
    def set_active_button(self, target: str):
        """Set the active navigation button."""
        if target in self.buttons:
            # Uncheck all buttons
            for button in self.buttons.values():
                button.setChecked(False)
            
            # Check the target button
            self.buttons[target].setChecked(True)
            self.active_button = target
    
    def get_active_button(self) -> str:
        """Get the currently active button ID."""
        return self.active_button
