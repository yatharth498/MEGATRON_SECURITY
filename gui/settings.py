"""
MEGATRON Settings View for PySide6 GUI
"""
import sys
from pathlib import Path

try:
    from PySide6.QtCore import Qt, Signal
    from PySide6.QtWidgets import (
        QWidget, QVBoxLayout, QHBoxLayout, QLabel,
        QFrame, QComboBox, QFormLayout, QGroupBox
    )
    from PySide6.QtGui import QFont
except ImportError:
    print("PySide6 is not installed. Please install it via: pip install PySide6")
    sys.exit(1)

# Append project root to sys.path
sys.path.append(str(Path(__file__).resolve().parents[2]))

from gui.gui_utils import ActionButton

class SettingsWidget(QWidget):
    """
    Settings view widget.
    Allows users to change application settings like the theme.
    """
    theme_changed = Signal(str)
    status_message = Signal(str)

    def __init__(self, style_manager, monospace_font, parent=None):
        super().__init__(parent)
        self.style_manager = style_manager
        self.monospace_font = monospace_font
        
        self.setObjectName("settingsView")
        
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(28, 24, 28, 24)
        main_layout.setSpacing(24)
        
        # --- Header ---
        header_label = QLabel("Settings")
        header_label.setObjectName("viewTitle")
        header_font = QFont()
        header_font.setPointSize(20)
        header_font.setWeight(QFont.Weight.Bold)
        header_label.setFont(header_font)
        main_layout.addWidget(header_label)
        
        # --- Main Content Area ---
        content_frame = QFrame()
        content_frame.setObjectName("contentFrame")
        content_layout = QVBoxLayout(content_frame)
        content_layout.setSpacing(20)
        content_layout.setContentsMargins(0, 0, 0, 0)
        
        # --- Appearance Settings ---
        appearance_group = QGroupBox("Appearance")
        appearance_layout = QFormLayout(appearance_group)
        appearance_layout.setSpacing(16)
        
        theme_label = QLabel("Theme:")
        theme_label.setFont(QFont("Segoe UI", 13))
        
        self.theme_combo = QComboBox()
        self.theme_combo.addItems(["Light", "Dark", "Cyberpunk"])
        self.theme_combo.currentTextChanged.connect(self._on_theme_changed)
        
        appearance_layout.addRow(theme_label, self.theme_combo)
        
        # --- About Section ---
        about_group = QGroupBox("About MEGATRON")
        about_layout = QVBoxLayout(about_group)
        about_layout.setSpacing(12)
        
        version_label = QLabel("Version: 3.1.0")
        version_label.setFont(QFont("Segoe UI", 12))
        author_label = QLabel("Author: ☠︎ ☣ CUTEVIL ☣ ☠︎")
        author_label.setFont(QFont("Segoe UI", 12))
        
        about_layout.addWidget(version_label)
        about_layout.addWidget(author_label)
        
        content_layout.addWidget(appearance_group)
        content_layout.addWidget(about_group)
        content_layout.addStretch()
        
        main_layout.addWidget(content_frame)
        
        self._load_initial_settings()

    def _load_initial_settings(self):
        """Load and apply the initial settings."""
        if self.style_manager:
            current_theme = self.style_manager.get_current_theme()
            self.theme_combo.setCurrentText(current_theme.capitalize())

    def _on_theme_changed(self, theme_name: str):
        """Handle theme change from the combobox."""
        theme = theme_name.lower()
        if self.style_manager:
            self.style_manager.set_theme(theme)
            self.theme_changed.emit(theme)
            self.status_message.emit(f"Theme changed to {theme_name}")

    def showEvent(self, event):
        """Override showEvent to ensure settings are current."""
        super().showEvent(event)
        self._load_initial_settings()
