#!/usr/bin/env python3
"""
MEGATRON GUI Entry Point
Professional Phishing Detection & Risk Scoring Desktop Application
"""

import sys
import os
from pathlib import Path

# Add current directory to Python path for imports
sys.path.insert(0, str(Path(__file__).parent))

try:
    from PySide6.QtWidgets import QApplication
    from PySide6.QtCore import Qt, QDir
    from PySide6.QtGui import QIcon, QFontDatabase
except ImportError as e:
    print(f"PySide6 not found: {e}")
    print("Please install: pip install PySide6")
    sys.exit(1)

# Import our GUI components
from gui.main_window import MegatronMainWindow
from gui.styles import ThemeManager

def load_fonts():
    """Load custom fonts for the application."""
    # Try to load monospace font for technical data
    monospace_families = ["Consolas", "Monaco", "Lucida Console", "Courier New"]
    
    # QFontDatabase.families() is a static method in Qt 6.5+
    available_families = QFontDatabase.families()
    
    for family in monospace_families:
        if family in available_families:
            return family
    
    return "Courier"  # Fallback

def main():
    """Main entry point for MEGATRON GUI."""
    app = QApplication(sys.argv)
    
    # Set application metadata
    app.setApplicationName("MEGATRON")
    app.setApplicationVersion("3.1.0")
    app.setOrganizationName("MEGATRON Security")
    app.setOrganizationDomain("megatron.security")
    
    # Set application icon if available
    icon_path = Path(__file__).parent / "assets" / "icon.png"
    if icon_path.exists():
        app.setWindowIcon(QIcon(str(icon_path)))
    
    # Load fonts
    monospace_font = load_fonts()
    
    # Initialize style manager
    theme_manager = ThemeManager()
    theme_manager.apply_theme("dark")
    
    # Create and show main window
    window = MegatronMainWindow(theme_manager, monospace_font)
    window.show()
    
    # Start the application
    return app.exec()

if __name__ == "__main__":
    sys.exit(main())
