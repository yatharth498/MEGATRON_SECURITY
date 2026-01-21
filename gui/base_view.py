"""
MEGATRON GUI - Base View Component
Base class for all view components with common functionality
"""

from PySide6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox
from PySide6.QtCore import Signal, QThread, QObject
from PySide6.QtGui import QFont
import traceback
import logging


class BaseWorker(QObject):
    """Base worker class for background operations."""
    
    finished = Signal(object)  # Emits result data
    error = Signal(str)        # Emits error message
    progress = Signal(str)     # Emits progress messages
    
    def __init__(self):
        super().__init__()
        self._is_running = True
    
    def stop(self):
        """Stop the worker."""
        self._is_running = False
    
    def is_running(self) -> bool:
        """Check if worker is running."""
        return self._is_running


class BaseView(QWidget):
    """Base view class with common functionality."""
    
    status_message = Signal(str)  # Emits status messages to main window
    
    def __init__(self, title: str = "", description: str = ""):
        super().__init__()
        self.title = title
        self.description = description
        self.worker_thread = None
        self.current_worker = None
        
        self._setup_ui()
    
    def _setup_ui(self):
        """Setup the base UI components."""
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(20, 20, 20, 20)
        main_layout.setSpacing(15)
        
        # Header section
        self._setup_header(main_layout)
        
        # Content section (to be overridden by subclasses)
        self._setup_content(main_layout)
        
        # Status section
        self._setup_status(main_layout)
    
    def _setup_header(self, layout: QVBoxLayout):
        """Setup the header section."""
        if not self.title:
            return
        
        header_widget = QWidget()
        header_layout = QVBoxLayout(header_widget)
        header_layout.setContentsMargins(0, 0, 0, 10)
        
        # Title
        title_label = QLabel(self.title)
        title_font = QFont()
        title_font.setPointSize(18)
        title_font.setBold(True)
        title_label.setFont(title_font)
        title_label.setObjectName("viewTitle")
        
        # Description
        if self.description:
            desc_label = QLabel(self.description)
            desc_font = QFont()
            desc_font.setPointSize(10)
            desc_label.setFont(desc_font)
            desc_label.setObjectName("viewDescription")
            desc_label.setWordWrap(True)
            header_layout.addWidget(desc_label)
        
        header_layout.addWidget(title_label)
        layout.addWidget(header_widget)
    
    def _setup_content(self, layout: QVBoxLayout):
        """Setup the content section (to be overridden)."""
        pass
    
    def _setup_status(self, layout: QVBoxLayout):
        """Setup the status section."""
        self.status_label = QLabel("Ready")
        self.status_label.setObjectName("statusLabel")
        status_font = QFont()
        status_font.setPointSize(9)
        self.status_label.setFont(status_font)
        layout.addWidget(self.status_label)
    
    def update_status(self, message: str, timeout: int = 0):
        """Update the status message."""
        self.status_label.setText(message)
        self.status_message.emit(message)
        
        # Log status messages
        logging.info(f"[{self.__class__.__name__}] {message}")
    
    def create_risk_card(self, title: str = "Risk Assessment") -> QGroupBox:
        """Create a styled risk assessment card."""
        card = QGroupBox(title)
        card.setObjectName("riskCard")
        card.setMinimumHeight(150)
        return card
    
    def get_verdict_style(self, risk_score: float) -> dict:
        """Get styling for risk verdict based on score."""
        if risk_score < 0.3:
            return {
                "verdict": "LOW",
                "color": "#00aa00",
                "object_name": "verdictLow",
                "emoji": "🟢"
            }
        elif risk_score < 0.6:
            return {
                "verdict": "MEDIUM", 
                "color": "#ffaa00",
                "object_name": "verdictMedium",
                "emoji": "🟡"
            }
        elif risk_score < 0.8:
            return {
                "verdict": "HIGH",
                "color": "#ff6600", 
                "object_name": "verdictHigh",
                "emoji": "🟠"
            }
        else:
            return {
                "verdict": "CRITICAL",
                "color": "#ff0000",
                "object_name": "verdictCritical", 
                "emoji": "🔴"
            }
    
    def start_worker(self, worker_class, *args, **kwargs):
        """Start a background worker thread."""
        # Stop any existing worker
        self.stop_worker()
        
        # Create and setup worker
        self.current_worker = worker_class(*args, **kwargs)
        self.worker_thread = QThread()
        self.current_worker.moveToThread(self.worker_thread)
        
        # Connect worker signals
        self.current_worker.finished.connect(self._on_worker_finished)
        self.current_worker.error.connect(self._on_worker_error)
        self.current_worker.progress.connect(self._on_worker_progress)
        
        # Connect thread signals
        self.worker_thread.started.connect(self.current_worker.run)
        self.worker_thread.finished.connect(self.worker_thread.deleteLater)
        
        # Start the thread
        self.worker_thread.start()
        
        self.update_status("Processing...")
    
    def stop_worker(self):
        """Stop the current worker thread."""
        if self.current_worker:
            self.current_worker.stop()
            
        if self.worker_thread and self.worker_thread.isRunning():
            self.worker_thread.quit()
            self.worker_thread.wait()
            
        self.current_worker = None
        self.worker_thread = None
    
    def _on_worker_finished(self, result):
        """Handle worker completion."""
        self.stop_worker()
        self.update_status("Completed successfully")
        self.handle_worker_result(result)
    
    def _on_worker_error(self, error_msg: str):
        """Handle worker errors."""
        self.stop_worker()
        self.update_status(f"Error: {error_msg}")
        logging.error(f"Worker error in {self.__class__.__name__}: {error_msg}")
    
    def _on_worker_progress(self, progress_msg: str):
        """Handle worker progress updates."""
        self.update_status(progress_msg)
    
    def handle_worker_result(self, result):
        """Handle worker result (to be overridden by subclasses)."""
        pass
    
    def stop_scan(self):
        """Stop any running scan (to be overridden by scan views)."""
        self.stop_worker()
        self.update_status("Scan stopped")


class RiskDisplayMixin:
    """Mixin for displaying risk assessment results."""
    
    def create_verdict_label(self, risk_score: float) -> QLabel:
        """Create a verdict label with appropriate styling."""
        verdict_info = self.get_verdict_style(risk_score)
        
        label = QLabel(f"{verdict_info['emoji']} {verdict_info['verdict']}")
        label.setObjectName(verdict_info['object_name'])
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        return label
    
    def create_risk_score_bar(self, risk_score: float) -> 'QProgressBar':
        """Create a risk score progress bar."""
        from PySide6.QtWidgets import QProgressBar
        
        progress_bar = QProgressBar()
        progress_bar.setObjectName("riskProgress")
        progress_bar.setRange(0, 100)
        progress_bar.setValue(int(risk_score * 100))
        progress_bar.setFormat(f"Risk Score: {risk_score:.2f}")
        
        # Set color based on risk level
        verdict_info = self.get_verdict_style(risk_score)
        if hasattr(progress_bar, 'setStyleSheet'):
            progress_bar.setStyleSheet(f"""
                QProgressBar#riskProgress::chunk {{
                    background-color: {verdict_info['color']};
                }}
            """)
        
        return progress_bar