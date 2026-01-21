"""
MEGATRON Reports and History View for PySide6 GUI
"""
import os
import sys
import json
import subprocess
from pathlib import Path

try:
    from PySide6.QtCore import Qt, Signal, QSize, QThread
    from PySide6.QtWidgets import (
        QWidget, QVBoxLayout, QHBoxLayout, QLabel,
        QScrollArea, QFrame, QTableWidget, QTableWidgetItem,
        QHeaderView, QPushButton, QLineEdit
    )
    from PySide6.QtGui import QIcon, QBrush, QColor, QFont
except ImportError:
    print("PySide6 is not installed. Please install it via: pip install PySide6")
    sys.exit(1)

# Append project root to sys.path
sys.path.append(str(Path(__file__).resolve().parents[1]))

from gui.gui_utils import ActionButton, get_risk_color, get_available_reports

class ReportExportWorker(QThread):
    """Background worker to re-run a scan and generate a report."""
    completed = Signal(str)  # report path
    failed = Signal(str)     # error message

    def __init__(self, scan_type: str, target: str, parent=None):
        super().__init__(parent)
        self.scan_type = scan_type
        self.target = target

    def run(self):
        try:
            # Import core functions
            from megatron import analyze_target, scan_folder
            from megatron_utils import generate_report, compute_summary

            results = []
            summary = None

            if self.scan_type.lower() == "folder":
                folder_results = scan_folder(self.target)
                # scan_folder in utils returns only results; handle tuple from CLI version
                if isinstance(folder_results, tuple) and len(folder_results) == 2:
                    results, summary = folder_results
                else:
                    results = folder_results or []
                    summary = compute_summary(results)
            else:
                t = self.scan_type.lower()
                if t == "file":
                    t = "attachment"
                res = analyze_target(t, self.target)
                if res:
                    results.append(res)
                summary = compute_summary(results)

            if not results:
                self.failed.emit("No results produced for the selected history entry.")
                return

            report_path = generate_report(results, summary=summary)
            self.completed.emit(report_path)
        except Exception as e:
            self.failed.emit(str(e))

class ReportsView(QWidget):
    """
    Reports and History View widget.
    Displays scan history and provides access to generated reports.
    """
    status_message = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("reportsView")
        
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(28, 24, 28, 24)
        main_layout.setSpacing(24)
        
        # --- Header ---
        header_layout = QHBoxLayout()
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(16)
        
        header_label = QLabel("Scan History & Reports")
        header_label.setObjectName("viewTitle")
        header_font = QFont()
        header_font.setPointSize(20)
        header_font.setWeight(QFont.Weight.Bold)
        header_label.setFont(header_font)
        header_layout.addWidget(header_label)
        header_layout.addStretch()
        
        self.refresh_button = ActionButton("Refresh")
        self.refresh_button.setIcon(QIcon.fromTheme("view-refresh"))
        self.refresh_button.clicked.connect(self.load_data)
        header_layout.addWidget(self.refresh_button)
        
        self.export_button = ActionButton("Export Selected Report")
        self.export_button.clicked.connect(self.export_selected_report)
        header_layout.addWidget(self.export_button)
        
        self.open_reports_folder_button = ActionButton("Open Reports Folder")
        self.open_reports_folder_button.clicked.connect(self.open_reports_folder)
        header_layout.addWidget(self.open_reports_folder_button)
        
        main_layout.addLayout(header_layout)
        
        # --- Main Content Area ---
        content_frame = QFrame()
        content_frame.setObjectName("contentFrame")
        content_layout = QVBoxLayout(content_frame)
        
        # --- Scan History Table ---
        history_label = QLabel("Scan History")
        history_label.setObjectName("subheading")
        
        # Search/filter input
        search_layout = QHBoxLayout()
        search_label = QLabel("Search:")
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Filter by target, type, verdict...")
        self.search_input.textChanged.connect(self._apply_filter)
        search_layout.addWidget(search_label)
        search_layout.addWidget(self.search_input)
        
        self.history_table = QTableWidget()
        self.history_table.setObjectName("historyTable")
        self.history_table.setColumnCount(5)
        self.history_table.setHorizontalHeaderLabels(["Date", "Type", "Target", "Verdict", "Risk Score"])
        self.history_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.history_table.verticalHeader().setVisible(False)
        self.history_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.history_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.history_table.setAlternatingRowColors(True)
        self.history_table.setSortingEnabled(True)
        
        content_layout.addWidget(history_label)
        content_layout.addLayout(search_layout)
        content_layout.addWidget(self.history_table)
        
        main_layout.addWidget(content_frame)

    def load_data(self):
        """Load scan history from saved report files."""
        self.history_table.setRowCount(0)
        report_entries = get_available_reports()
        if not report_entries:
            self._add_empty_history_row()
            self.status_message.emit("No reports found.")
            return
        self.history_table.setRowCount(len(report_entries))
        for row, entry in enumerate(report_entries):
            self._populate_history_row(row, entry)
        self.status_message.emit(f"Loaded {len(report_entries)} report entries.")

    def _add_empty_history_row(self):
        self.history_table.setRowCount(1)
        item = QTableWidgetItem("No scan history found.")
        item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        self.history_table.setItem(0, 0, item)
        self.history_table.setSpan(0, 0, 1, self.history_table.columnCount())

    def _populate_history_row(self, row: int, entry: dict):
        """Fill a single row in the history table from a report entry."""
        timestamp = entry.get("timestamp", "N/A")
        scan_type = entry.get("scan_type", "N/A")
        target = str(entry.get("target", "N/A"))
        verdict = entry.get("verdict", "N/A")
        risk_score = float(entry.get("risk_score", 0.0))
        
        # Truncate long targets
        if len(target) > 60:
            target = target[:57] + "..."
            
        # Create table items
        timestamp_item = QTableWidgetItem(timestamp)
        scan_type_item = QTableWidgetItem(scan_type)
        target_item = QTableWidgetItem(target)
        verdict_item = QTableWidgetItem(verdict)
        risk_score_item = QTableWidgetItem(f"{risk_score:.2f}")
        
        # Set alignment
        risk_score_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        verdict_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        
        # Color verdict using risk score mapping
        color_hex = get_risk_color(risk_score)
        verdict_item.setForeground(QBrush(QColor(color_hex)))
        
        # Set tooltip for full target
        target_item.setToolTip(entry.get("target", "N/A"))
        
        # Add items to table
        self.history_table.setItem(row, 0, timestamp_item)
        self.history_table.setItem(row, 1, scan_type_item)
        self.history_table.setItem(row, 2, target_item)
        self.history_table.setItem(row, 3, verdict_item)
        self.history_table.setItem(row, 4, risk_score_item)

    def _apply_filter(self, text: str):
        """Filter rows in the history table based on search text."""
        query = (text or "").strip().lower()
        rows = self.history_table.rowCount()
        if not query:
            for r in range(rows):
                self.history_table.setRowHidden(r, False)
            return
        for r in range(rows):
            match = False
            for c in range(self.history_table.columnCount()):
                item = self.history_table.item(r, c)
                if item and query in item.text().lower():
                    match = True
                    break
            self.history_table.setRowHidden(r, not match)

    def open_reports_folder(self):
        """Open the 'reports' directory in the system's file explorer."""
        reports_dir = Path(__file__).resolve().parents[1] / "reports"
        
        if not reports_dir.exists():
            reports_dir.mkdir(exist_ok=True)
            self.status_message.emit("Created 'reports' directory.")

        try:
            if sys.platform == "win32":
                os.startfile(str(reports_dir))
            elif sys.platform == "darwin":
                subprocess.run(["open", str(reports_dir)], check=True)
            else: # linux
                subprocess.run(["xdg-open", str(reports_dir)], check=True)
            self.status_message.emit("Opened reports folder.")
        except (OSError, subprocess.CalledProcessError) as e:
            self.status_message.emit(f"Failed to open reports folder: {e}")

    def export_selected_report(self):
        """Export a report for the selected history entry by re-running the scan."""
        selected = self.history_table.selectedItems()
        if not selected:
            self.status_message.emit("Please select a history entry to export.")
            return

        row = self.history_table.currentRow()
        type_item = self.history_table.item(row, 1)
        target_item = self.history_table.item(row, 2)

        if not type_item or not target_item:
            self.status_message.emit("Invalid selection.")
            return

        scan_type = type_item.text()
        target = target_item.toolTip() or target_item.text()

        self.status_message.emit(f"Exporting report for {scan_type}: {target}")

        self.worker = ReportExportWorker(scan_type, target, self)
        self.worker.completed.connect(self._on_export_complete)
        self.worker.failed.connect(self._on_export_failed)
        self.worker.start()

    def _on_export_complete(self, report_path: str):
        self.status_message.emit(f"Report generated: {report_path}")

    def _on_export_failed(self, error: str):
        self.status_message.emit(f"Export failed: {error}")

    def showEvent(self, event):
        """Override showEvent to load data when the view is shown."""
        super().showEvent(event)
        self.load_data()
