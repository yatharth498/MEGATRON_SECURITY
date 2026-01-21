"""
MEGATRON Folder Scanning Module for PySide6 GUI
"""
import os
import sys
import time
from pathlib import Path

try:
    from PySide6.QtCore import Qt, Signal, QThread, QTimer
    from PySide6.QtWidgets import (
        QWidget, QVBoxLayout, QHBoxLayout, QLabel,
        QPushButton, QProgressBar, QScrollArea, QFrame,
        QFileDialog, QTableWidget, QTableWidgetItem, QHeaderView, QSizePolicy
    )
    from PySide6.QtGui import QColor
except ImportError:
    print("PySide6 is not installed. Please install it via: pip install PySide6")
    sys.exit(1)

# Append project root to sys.path
sys.path.append(str(Path(__file__).resolve().parents[2]))

from gui.gui_utils import (
    ScanResultCard, RiskFactorCard, IOCWidget,
    FileSelectorWidget, LoadingWidget, ActionButton, get_risk_color,
    ScanResultDialog
)

class FolderScanWorker(QThread):
    """
    Worker thread for performing folder scans to prevent UI freezing.
    Emits signals for progress updates, results, and errors.
    """
    progress_updated = Signal(str, float)
    scan_complete = Signal(dict)
    error_occurred = Signal(str)

    def __init__(self, folder_path: str, parent=None):
        super().__init__(parent)
        self.folder_path = folder_path
        self.is_cancelled = False

    def run(self):
        """Execute the folder scan."""
        try:
            from megatron import scan_folder

            self.progress_updated.emit(f"Starting scan on: {os.path.basename(self.folder_path)}", 0)
            
            # This is a simplified progress simulation.
            # A more accurate implementation would require scan_folder to be generator
            # or accept a callback to report progress.
            for i in range(1, 10):
                if self.is_cancelled:
                    self.progress_updated.emit("Scan cancelled.", 100)
                    return
                self.progress_updated.emit(f"Scanning file {i}...", i * 10)
                time.sleep(0.2)

            if self.is_cancelled:
                self.progress_updated.emit("Scan cancelled.", 100)
                return

            results = scan_folder(self.folder_path)
            self.progress_updated.emit("Scan finished. Aggregating results...", 95)
            
            # Add metadata for the report
            if isinstance(results, tuple) and len(results) == 2:
                files_results, summary = results
            else:
                files_results = results or []
                summary = {}
            results_with_meta = {
                "scan_type": "Folder Scan",
                "target": self.folder_path,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "results": files_results,
                "summary": summary
            }
            
            self.progress_updated.emit("Done.", 100)
            self.scan_complete.emit(results_with_meta)

        except Exception as e:
            self.error_occurred.emit(f"An error occurred during folder scan: {e}")

    def stop(self):
        """Stop the scanning thread."""
        self.is_cancelled = True


class FolderScanView(QWidget):
    """
    Folder Scan View widget.
    Allows users to select a folder and view scan results.
    """
    status_message = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.current_scan_worker = None
        self.current_folder_path = None
        
        self.setObjectName("folderScanView")
        
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(28, 24, 28, 24)
        main_layout.setSpacing(24)
        
        # --- Header ---
        header_layout = QHBoxLayout()
        header_label = QLabel("Folder Scan")
        header_label.setObjectName("viewTitle")
        header_layout.addWidget(header_label)
        header_layout.addStretch()
        main_layout.addLayout(header_layout)
        
        # --- Main Content Area ---
        content_frame = QFrame()
        content_frame.setObjectName("contentFrame")
        self.content_layout = QVBoxLayout(content_frame)
        
        # Initial state: Folder selection
        self.selection_widget = self._create_selection_widget()
        
        # Progress state: Shows during scan
        self.progress_widget = self._create_progress_widget()
        self.progress_widget.setVisible(False)
        
        # Results state: Shows after scan
        self.results_widget = self._create_results_widget()
        self.results_widget.setVisible(False)
        
        self.content_layout.addWidget(self.selection_widget)
        self.content_layout.addWidget(self.progress_widget)
        self.content_layout.addWidget(self.results_widget)
        
        main_layout.addWidget(content_frame)
        
    def _create_selection_widget(self) -> QWidget:
        """Create the widget for folder selection."""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(40, 40, 40, 40)
        layout.setSpacing(20)
        
        self.folder_selector = FileSelectorWidget(
            mode="folder",
            drop_text="Drag & drop a folder here or click to browse",
            dialog_title="Select Folder"
        )
        self.folder_selector.file_selected.connect(self._on_folder_selected)
        
        # Selected path label
        self.selected_label = QLabel("No folder selected")
        self.selected_label.setObjectName("techData")
        self.selected_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        layout.addWidget(self.folder_selector)
        layout.addWidget(self.selected_label)
        
        button_layout = QHBoxLayout()
        button_layout.setSpacing(12)
        button_layout.addStretch()
        
        # Buttons row: Start, Clear, Open in Explorer
        self.scan_button = ActionButton("Start Scan")
        self.scan_button.setObjectName("scanButton")
        self.scan_button.setFixedWidth(160)
        self.scan_button.setToolTip("Scan all files in the selected folder")
        self.scan_button.setEnabled(False)
        self.scan_button.clicked.connect(self.start_scan)
        button_layout.addWidget(self.scan_button)
        
        self.clear_button = ActionButton("Clear Selection")
        self.clear_button.setObjectName("actionButton")
        self.clear_button.setFixedWidth(140)
        self.clear_button.setToolTip("Reset selection and choose a new folder")
        self.clear_button.clicked.connect(self.reset_to_selection)
        button_layout.addWidget(self.clear_button)
        
        self.open_button = ActionButton("Open in Explorer")
        self.open_button.setObjectName("actionButton")
        self.open_button.setFixedWidth(160)
        self.open_button.setToolTip("Open the selected folder in system Explorer")
        self.open_button.clicked.connect(self._open_selected_folder)
        button_layout.addWidget(self.open_button)
        
        button_layout.addStretch()
        layout.addLayout(button_layout)
        
        return widget

    def _on_folder_selected(self, folder_path: str):
        """Handle folder selection from the FileSelectorWidget."""
        if folder_path and os.path.isdir(folder_path):
            self.current_folder_path = folder_path
            self.scan_button.setEnabled(True)
            self.selected_label.setText(folder_path)
            self.status_message.emit(f"Folder selected: {folder_path}")
        else:
            self.current_folder_path = None
            self.scan_button.setEnabled(False)
            self.folder_selector.clear_selection()
            self.selected_label.setText("No folder selected")

    def _create_progress_widget(self) -> QWidget:
        """Create the widget to display scan progress."""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(20)
        
        self.loading_widget = LoadingWidget()
        
        self.progress_label = QLabel("Preparing folder scan...")
        self.progress_label.setObjectName("progressLabel")
        self.progress_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setTextVisible(False)
        
        self.stop_scan_button = ActionButton("Cancel Scan")
        self.stop_scan_button.setObjectName("actionButton")
        self.stop_scan_button.setFixedWidth(140)
        self.stop_scan_button.setToolTip("Stop the current scan")
        self.stop_scan_button.clicked.connect(self.stop_scan)
        
        layout.addWidget(self.loading_widget)
        layout.addWidget(self.progress_label)
        layout.addWidget(self.progress_bar)
        layout.addWidget(self.stop_scan_button)
        
        return widget

    def _create_results_widget(self) -> QWidget:
        """Create the widget to display scan results."""
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setSpacing(15)
        
        # Summary area placeholder (will be populated in display_results)
        self.summary_container = QVBoxLayout()
        layout.addLayout(self.summary_container)
        
        # Results Table
        self.results_table = QTableWidget()
        self.results_table.setColumnCount(4)
        self.results_table.setHorizontalHeaderLabels(["Filename", "Risk Score", "Verdict", "Action"])
        self.results_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.results_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.results_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.results_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Fixed)
        self.results_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.results_table.setSelectionBehavior(QTableWidget.SelectRows)
        
        layout.addWidget(self.results_table)
        
        # Action Buttons
        action_layout = QHBoxLayout()
        action_layout.setSpacing(12)
        action_layout.addStretch()
        
        # Save Report
        self.save_report_button = ActionButton("Save Report")
        self.save_report_button.setObjectName("actionButton")
        self.save_report_button.setFixedWidth(140)
        self.save_report_button.setToolTip("Save consolidated report to the reports folder")
        self.save_report_button.clicked.connect(self._save_report)
        action_layout.addWidget(self.save_report_button)
        
        # Export JSON (raw)
        self.export_json_button = ActionButton("Export JSON")
        self.export_json_button.setObjectName("actionButton")
        self.export_json_button.setFixedWidth(140)
        self.export_json_button.setToolTip("Export raw results JSON to a chosen location")
        self.export_json_button.clicked.connect(self._export_json)
        action_layout.addWidget(self.export_json_button)
        
        self.new_scan_button = ActionButton("New Scan")
        self.new_scan_button.setObjectName("actionButton")
        self.new_scan_button.setFixedWidth(140)
        self.new_scan_button.setToolTip("Reset and choose a new folder to scan")
        self.new_scan_button.clicked.connect(self.reset_to_selection)
        action_layout.addWidget(self.new_scan_button)
        
        layout.addLayout(action_layout)
        
        return container

    def display_results(self, results_data: dict):
        """Display the aggregated scan results."""
        self.progress_widget.setVisible(False)
        self.loading_widget.stop_animation()
        self.last_results_data = results_data
        
        # Clear summary
        while self.summary_container.count():
            child = self.summary_container.takeAt(0)
            if child.widget():
                child.widget().deleteLater()
        
        # Summary Card
        summary_card = self._create_summary_card(results_data)
        self.summary_container.addWidget(summary_card)
        
        # Populate Table
        files_results = results_data.get("results", [])
        self.results_table.setRowCount(len(files_results))
        if not files_results:
            no_results = QLabel("No files were analyzed or no threats found.")
            no_results.setObjectName("italicText")
            self.summary_container.addWidget(no_results)
            self.results_widget.setVisible(True)
            return
        
        for row, result in enumerate(files_results):
            # Filename
            target = result.get("target", "Unknown")
            filename = os.path.basename(target)
            self.results_table.setItem(row, 0, QTableWidgetItem(filename))
            
            # Risk Score
            score = result.get("score", 0.0)
            score_item = QTableWidgetItem(f"{score:.2f}")
            score_item.setTextAlignment(Qt.AlignCenter)
            self.results_table.setItem(row, 1, score_item)
            
            # Verdict
            verdict = result.get("verdict", "UNKNOWN")
            verdict_item = QTableWidgetItem(verdict)
            verdict_item.setTextAlignment(Qt.AlignCenter)
            
            # Color code verdict
            color = QColor(get_risk_color(score))
            verdict_item.setForeground(color)
            self.results_table.setItem(row, 2, verdict_item)
            
            # Set row height to accommodate button
            self.results_table.setRowHeight(row, 50)
            
            # Details Button with STRICT size constraints
            details_btn = QPushButton("View")
            details_btn.setObjectName("tableActionButton")
            
            # FIXED SIZE - button MUST stay this size
            details_btn.setFixedHeight(26)
            details_btn.setFixedWidth(70)
            
            # Disable size expansion
            size_policy = QSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
            details_btn.setSizePolicy(size_policy)
            
            details_btn.setCursor(Qt.PointingHandCursor)
            details_btn.setToolTip(f"View detailed results for {os.path.basename(result.get('target', ''))}")
            details_btn.clicked.connect(lambda checked=False, r=result: self._show_details(r))
            
            # Center the button in the cell
            cell_widget = QWidget()
            cell_layout = QHBoxLayout(cell_widget)
            cell_layout.setContentsMargins(0, 2, 0, 2)
            cell_layout.setSpacing(0)
            cell_layout.addStretch()
            cell_layout.addWidget(details_btn, alignment=Qt.AlignCenter)
            cell_layout.addStretch()
            
            self.results_table.setCellWidget(row, 3, cell_widget)
            
        self.results_widget.setVisible(True)
        self.status_message.emit("Folder scan complete.")

    def _show_details(self, result):
        """Show details dialog for a specific result."""
        dialog = ScanResultDialog(result, self)
        dialog.exec()
        self.results_widget.setVisible(True)
        self.status_message.emit("Folder scan complete.")
    
    def _open_selected_folder(self):
        """Open the selected folder in system file explorer."""
        if not self.current_folder_path:
            self.status_message.emit("No folder selected.")
            return
        try:
            if sys.platform == "win32":
                os.startfile(self.current_folder_path)
            elif sys.platform == "darwin":
                import subprocess
                subprocess.run(["open", self.current_folder_path], check=True)
            else:
                import subprocess
                subprocess.run(["xdg-open", self.current_folder_path], check=True)
            self.status_message.emit("Opened folder in explorer.")
        except Exception as e:
            self.status_message.emit(f"Failed to open folder: {e}")

    def _create_summary_card(self, data: dict) -> QWidget:
        """Create a summary card for the folder scan."""
        card = QFrame()
        card.setObjectName("summaryCard")
        layout = QVBoxLayout(card)
        
        title = QLabel(f"Scan Summary for: {os.path.basename(data['target'])}")
        title.setObjectName("cardTitle")
        
        summary = data.get('summary', {})
        total_scanned = summary.get('total_scanned', 0)
        dist = summary.get('distribution', {})
        avg_score = summary.get('average_score', 0.0)
        highest = summary.get('highest_risk', {})
        highest_str = ""
        if highest and highest.get('target'):
            highest_str = f"<br><b>Highest Risk:</b> {highest.get('target')} ({highest.get('verdict')} @ {highest.get('score', 0.0):.2f})"
        
        dist_str = ", ".join([f"{k}: {v}" for k, v in dist.items()]) if dist else "LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0"
        summary_text = (
            f"<b>Total Files Scanned:</b> {total_scanned}<br>"
            f"<b>Risk Distribution:</b> {dist_str}<br>"
            f"<b>Average Score:</b> {avg_score:.2f}"
            f"{highest_str}"
        )
        summary_label = QLabel(summary_text)
        
        layout.addWidget(title)
        layout.addWidget(summary_label)
        
        return card

    def _create_error_card(self, file_result: dict) -> QWidget:
        """Create a card to display an error for a specific file."""
        card = QFrame()
        card.setObjectName("errorCard")
        layout = QVBoxLayout(card)
        
        filename = os.path.basename(file_result.get('file_path', 'Unknown File'))
        error_msg = file_result.get('error', 'An unknown error occurred.')
        
        title = QLabel(f"Error scanning: {filename}")
        title.setObjectName("errorTitle")
        
        error_label = QLabel(error_msg)
        
        layout.addWidget(title)
        layout.addWidget(error_label)
        
        return card

    def start_scan(self):
        """Initiate the folder scan."""
        if not self.current_folder_path:
            self.status_message.emit("No folder selected for scanning.")
            return
            
        self.selection_widget.setVisible(False)
        self.results_widget.setVisible(False)
        self.progress_widget.setVisible(True)
        
        self.current_scan_worker = FolderScanWorker(self.current_folder_path)
        self.current_scan_worker.progress_updated.connect(self.update_progress)
        self.current_scan_worker.scan_complete.connect(self.display_results)
        self.current_scan_worker.error_occurred.connect(self.handle_error)
        self.current_scan_worker.start()
        
        self.status_message.emit(f"Scanning folder: {self.current_folder_path}")

    def stop_scan(self):
        """Stop the current scan."""
        if self.current_scan_worker and self.current_scan_worker.isRunning():
            self.current_scan_worker.stop()
            self.status_message.emit("Scan cancellation requested.")
            self.stop_scan_button.setText("Cancelling...")
            self.stop_scan_button.setEnabled(False)

    def update_progress(self, message: str, value: float):
        """Update the progress bar and label."""
        self.progress_label.setText(message)
        self.progress_bar.setValue(int(value))
        
        if value == 100 and "cancelled" in message.lower():
            QTimer.singleShot(1000, self.reset_to_selection)

    def handle_error(self, error_message: str):
        """Handle errors from the scan worker."""
        self.status_message.emit(error_message)
        print(f"ERROR: {error_message}")
        self.reset_to_selection()
    
    def _save_report(self):
        """Generate and save a consolidated report for the folder scan."""
        try:
            from megatron_utils import generate_report, compute_summary
            results = []
            # Collect table data back from the UI? Prefer using last scan data.
            # Store last scan results in memory for exporting.
            # Build from table if needed; here we rely on last scan payload.
            # We will store last_results_data in display_results.
            summary = None
            if hasattr(self, "last_results_data"):
                payload = self.last_results_data
                results = payload.get("results", [])
                summary = payload.get("summary")
            if not results:
                self.status_message.emit("No results to save.")
                return
            report_path = generate_report(results, summary=summary)
            self.status_message.emit(f"Report saved: {report_path}")
        except Exception as e:
            self.status_message.emit(f"Failed to save report: {e}")
    
    def _export_json(self):
        """Export raw results as JSON to a custom path."""
        if not hasattr(self, "last_results_data") or not self.last_results_data:
            self.status_message.emit("No results to export.")
            return
        try:
            from PySide6.QtWidgets import QFileDialog
            file_path, _ = QFileDialog.getSaveFileName(
                self, "Export Folder Scan JSON", "", "JSON Files (*.json)"
            )
            if not file_path:
                return
            import json
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(self.last_results_data, f, indent=2, default=str)
            self.status_message.emit(f"Exported JSON: {file_path}")
        except Exception as e:
            self.status_message.emit(f"Failed to export JSON: {e}")

    def reset_to_selection(self):
        """Reset the view to the initial folder selection state."""
        self.progress_widget.setVisible(False)
        self.results_widget.setVisible(False)
        self.selection_widget.setVisible(True)
        
        self.loading_widget.stop_animation()
        self.stop_scan_button.setText("Cancel Scan")
        self.stop_scan_button.setEnabled(True)
        
        self.current_folder_path = None
        self.scan_button.setEnabled(False)
        self.folder_selector.clear_selection()
        self.selected_label.setText("No folder selected")
        
        self.status_message.emit("Ready for new folder scan.")

    def showEvent(self, event):
        """Override showEvent to focus on the selector when the view is shown."""
        super().showEvent(event)
        # Use a QTimer to ensure focus is set after the event loop is idle
        QTimer.singleShot(0, self.folder_selector.setFocus)
