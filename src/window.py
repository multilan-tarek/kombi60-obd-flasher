"""Compact Qt presentation for programming and coding jobs."""

from pathlib import Path

from PySide6.QtCore import QLocale, QThread, Signal
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QFileDialog,
    QComboBox,
    QGroupBox,
    QHBoxLayout,
    QLineEdit,
    QMainWindow,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)
from serial.tools import list_ports

from .programming import FlashSession
from .coding import CodingSession, parse_nettodat, save_coding
from .serial_transport import DiagnosticSerial
from .transport import DiagnosticSocket


def diagnostic_connection(host, port, serial_port, interrupted):
    if serial_port is not None:
        return DiagnosticSerial(serial_port, interrupted=interrupted)
    if host is not None:
        return DiagnosticSocket(host, port, interrupted=interrupted)
    raise ValueError("Select serial port")


class FlashWorker(QThread):
    message = Signal(str)
    progress = Signal(int, int)
    result = Signal(bool, str)

    def __init__(self, path, host=None, port=6801, parent=None, serial_port=None):
        super().__init__(parent)
        self.path = path
        self.host = host
        self.port = port
        self.serial_port = serial_port

    def run(self):
        try:
            data = self.path.read_bytes()
            connection = diagnostic_connection(self.host, self.port, self.serial_port, self.isInterruptionRequested)
            with connection:
                session = FlashSession(
                    connection,
                    log=self.message.emit,
                    progress=self.progress.emit,
                    interrupted=self.isInterruptionRequested,
                )
                session.program(data)
            self.result.emit(True, "Flash complete")
        except (OSError, ValueError, RuntimeError) as error:
            self.result.emit(False, str(error))


class CodingWorker(QThread):
    message = Signal(str)
    progress = Signal(int, int)
    result = Signal(bool, str)

    def __init__(self, path, write=False, host=None, port=6801, parent=None, serial_port=None):
        super().__init__(parent)
        self.path = Path(path)
        self.write = write
        self.host = host
        self.port = port
        self.serial_port = serial_port

    def run(self):
        try:
            entries = parse_nettodat(self.path.read_text(encoding="utf-8-sig")) if self.write else None
            connection = diagnostic_connection(self.host, self.port, self.serial_port, self.isInterruptionRequested)
            with connection:
                session = CodingSession(connection, self.message.emit, self.progress.emit, self.isInterruptionRequested)
                if self.write:
                    written = session.write(entries)
                    message = "Coding written" if written else "Coding unchanged"
                else:
                    blocks = session.read()
                    if self.isInterruptionRequested():
                        raise RuntimeError("Stopped")
                    save_coding(self.path, blocks)
                    message = "Coding saved"
            self.result.emit(True, message)
        except (OSError, ValueError, RuntimeError) as error:
            self.result.emit(False, str(error))


class MainWindow(QMainWindow):
    def __init__(self, host=None, port=6801, serial_port=None):
        super().__init__()
        self.setWindowTitle("Cluster OBD Flasher")
        self.setLocale(QLocale.c())
        self.resize(640, 420)
        self.setMinimumSize(420, 360)
        self.host = host
        self.port = port
        self.path = None
        self.coding_path = None
        self.worker = None
        self.closing = False

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)
        serial_row = QHBoxLayout()
        serial_row.setSpacing(8)
        self.serial_input = QComboBox()
        self.serial_input.setPlaceholderText("Select serial port")
        self.serial_input.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.serial_input.setMinimumContentsLength(12)
        self.serial_input.currentIndexChanged.connect(self.update_controls)
        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.clicked.connect(self.refresh_ports)
        serial_row.addWidget(self.serial_input, 1)
        serial_row.addWidget(self.refresh_button)
        layout.addLayout(serial_row)

        self.flashing_group = QGroupBox("Flashing")
        flashing_row = QHBoxLayout(self.flashing_group)
        flashing_row.setContentsMargins(12, 8, 12, 12)
        flashing_row.setSpacing(8)
        self.file_input = QLineEdit()
        self.file_input.setReadOnly(True)
        self.file_input.setPlaceholderText("Select BIN file")
        self.file_input.setTextMargins(6, 3, 6, 3)
        self.browse_button = QPushButton("Browse…")
        self.browse_button.clicked.connect(self.choose_file)
        self.flash_button = QPushButton("Flash")
        self.flash_button.setEnabled(False)
        self.flash_button.clicked.connect(self.start_flash)
        flashing_row.addWidget(self.file_input, 1)
        flashing_row.addWidget(self.browse_button)
        flashing_row.addWidget(self.flash_button)
        layout.addWidget(self.flashing_group)

        self.coding_group = QGroupBox("Coding")
        coding_buttons = QHBoxLayout(self.coding_group)
        coding_buttons.setContentsMargins(12, 8, 12, 12)
        coding_buttons.setSpacing(8)
        self.read_coding_button = QPushButton("Read coding")
        self.read_coding_button.clicked.connect(lambda: self.start_coding(False))
        self.write_coding_button = QPushButton("Write coding")
        self.write_coding_button.clicked.connect(lambda: self.start_coding(True))
        coding_buttons.addWidget(self.read_coding_button)
        coding_buttons.addWidget(self.write_coding_button)
        coding_buttons.addStretch(1)
        layout.addWidget(self.coding_group)

        buttons = (
            self.refresh_button,
            self.browse_button,
            self.flash_button,
            self.read_coding_button,
            self.write_coding_button,
        )
        button_width = max(96, *(button.sizeHint().width() for button in buttons))
        for button in buttons:
            button.setFixedWidth(button_width)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        layout.addWidget(self.progress)

        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumBlockCount(10000)
        self.log.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        layout.addWidget(self.log, 1)
        self.setCentralWidget(content)
        self.serial_input.setVisible(self.host is None)
        self.refresh_button.setVisible(self.host is None)
        self.refresh_ports()
        if serial_port is not None and self.host is None:
            self.serial_input.setCurrentIndex(self.serial_input.findData(serial_port))
        self.update_controls()

    def refresh_ports(self):
        if self.worker is not None or self.host is not None:
            return
        selected = self.serial_input.currentData()
        try:
            devices = sorted({port.device for port in list_ports.comports() if port.device})
        except OSError as error:
            devices = []
            self.log.appendPlainText(str(error))
        self.serial_input.blockSignals(True)
        self.serial_input.clear()
        for device in devices:
            self.serial_input.addItem(device, device)
        self.serial_input.setCurrentIndex(self.serial_input.findData(selected) if selected is not None else -1)
        self.serial_input.blockSignals(False)
        self.update_controls()

    def update_controls(self):
        idle = self.worker is None
        self.serial_input.setEnabled(idle and self.host is None)
        self.refresh_button.setEnabled(idle and self.host is None)
        self.browse_button.setEnabled(idle)
        selected = self.host is not None or self.serial_input.currentData() is not None
        self.flash_button.setEnabled(idle and self.path is not None and selected)
        self.read_coding_button.setEnabled(idle and selected)
        self.write_coding_button.setEnabled(idle and selected)

    def set_file(self, path):
        self.path = Path(path).expanduser().resolve()
        self.file_input.setText(str(self.path))
        self.update_controls()

    def choose_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Open BIN", str(self.path or Path.home()), "BIN files (*.bin);;All files (*)"
        )
        if path:
            self.set_file(path)

    def start_flash(self):
        serial_port = self.serial_input.currentData() if self.host is None else None
        if self.path is None or self.worker is not None or (self.host is None and serial_port is None):
            return
        self.start_worker(FlashWorker(self.path, self.host, self.port, self, serial_port=serial_port), self.path.name)

    def start_coding(self, write):
        serial_port = self.serial_input.currentData() if self.host is None else None
        if self.worker is not None or (self.host is None and serial_port is None):
            return
        initial = str(self.coding_path or Path.home() / "NETTODAT.TRC")
        if write:
            path, _ = QFileDialog.getOpenFileName(
                self, "Write coding", initial, "Coding files (*.TRC *.MAN *.trc *.man);;All files (*)"
            )
        else:
            path, _ = QFileDialog.getSaveFileName(self, "Read coding", initial, "Coding files (*.TRC *.trc)")
        if not path:
            return
        path = Path(path).expanduser().resolve()
        if not write and self.path is not None and path == self.path:
            self.log.appendPlainText("Coding output must use a separate file")
            return
        self.coding_path = path
        worker = CodingWorker(path, write, self.host, self.port, self, serial_port=serial_port)
        self.start_worker(worker, f"{'Write' if write else 'Read'} coding\n{path}")

    def start_worker(self, worker, message):
        self.log.clear()
        self.log.appendPlainText(message)
        self.set_progress(0, 0)
        self.worker = worker
        self.update_controls()
        self.worker.message.connect(self.log.appendPlainText)
        self.worker.progress.connect(self.set_progress)
        self.worker.result.connect(self.show_result)
        self.worker.finished.connect(self.worker_finished)
        self.worker.start()

    def set_progress(self, done, total):
        self.progress.setRange(0, total)
        self.progress.setValue(done)

    def show_result(self, success, message):
        if success:
            self.set_progress(100, 100)
        elif self.progress.maximum() == 0:
            self.set_progress(0, 100)
        self.log.appendPlainText(message)

    def worker_finished(self):
        self.worker.deleteLater()
        self.worker = None
        self.refresh_ports()
        self.update_controls()
        if self.closing:
            self.close()

    def closeEvent(self, event):
        if self.worker is not None:
            self.closing = True
            self.worker.requestInterruption()
            event.ignore()
            return
        super().closeEvent(event)
