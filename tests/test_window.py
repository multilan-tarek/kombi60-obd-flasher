"""Exercise the Qt worker's real I/O failures and cooperative shutdown."""

import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QGroupBox,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QTabWidget,
)

from src import __main__ as entrypoint
from src.transport import FastStream, FastTelegram, encode_fast
from src.window import CodingWorker, FlashWorker, MainWindow


def wait_for(application, condition, timeout=3):
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() >= deadline:
            return False
        application.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 5)
        time.sleep(0.001)
    application.processEvents()
    return True


class RejectionEndpoint:
    """Reply only with an IDENT rejection, EOF, or no data; never report success."""

    def __init__(self, mode="nrc"):
        self.mode = mode
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.stop = threading.Event()
        self.received = threading.Event()
        self.disconnected = threading.Event()
        self.requests = []
        self.error = None
        self.thread = threading.Thread(target=self.run)
        self.thread.start()

    def run(self):
        try:
            with self.listener:
                while not self.stop.is_set():
                    try:
                        connection, _ = self.listener.accept()
                    except socket.timeout:
                        continue
                    with connection:
                        connection.settimeout(0.1)
                        stream = FastStream()
                        while not self.stop.is_set():
                            try:
                                data = connection.recv(4096)
                            except socket.timeout:
                                continue
                            if not data:
                                self.disconnected.set()
                                return
                            packets = stream.feed(data)
                            if not packets:
                                continue
                            self.requests.extend(packet.payload for packet in packets)
                            self.received.set()
                            if self.mode == "eof":
                                return
                            if self.mode == "nrc":
                                packet = FastTelegram(0xF1, 0x60, bytes.fromhex("7F 1A 22"))
                                connection.sendall(encode_fast(packet))
                                self.mode = "hold"
        except BaseException as error:
            self.error = repr(error)

    def close(self):
        self.stop.set()
        self.thread.join(3)
        if self.thread.is_alive():
            raise RuntimeError("The local rejection endpoint failed to stop")


class SerialRejection:
    """Exercise serial worker ownership using only a negative diagnostic response."""

    def __init__(self, mode="nrc"):
        self.mode = mode
        self.received = threading.Event()
        self.release = threading.Event()
        self.requests = []
        self.opened = []
        self.closed = False
        self.interrupted = lambda: False

    def open(self, device, interrupted):
        self.opened.append(device)
        self.interrupted = interrupted
        return self

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def request(self, payload, **kwargs):
        self.requests.append(bytes(payload))
        self.received.set()
        deadline = time.monotonic() + 3
        while not self.release.wait(0.01):
            if self.interrupted():
                raise RuntimeError("Stopped")
            if time.monotonic() >= deadline:
                raise TimeoutError("The serial rejection fixture timed out")
        if self.mode == "unplug":
            raise OSError("Serial device disconnected")
        return bytes.fromhex("7F 1A 22")


class WindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.application = QApplication.instance() or QApplication([])
        cls.application.setStyle("Fusion")
        cls.application.setQuitOnLastWindowClosed(False)

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / "temporary cluster.bin"
        self.path.write_bytes(bytes(range(256)) * (0x60000 // 256))
        self.original = self.path.read_bytes()
        self.endpoint = None
        self.serial_reply = None
        self.selected_device = "/dev/cu.usbserial-QA123"
        self.devices = [
            SimpleNamespace(device="/dev/tty.Bluetooth-Incoming-Port"),
            SimpleNamespace(device=self.selected_device),
            SimpleNamespace(device="/dev/tty.debug-console"),
        ]
        self.enumeration = patch("src.window.list_ports.comports", return_value=self.devices)
        self.comports = self.enumeration.start()
        self.addCleanup(self.enumeration.stop)
        self.transport_patches = []
        self.window = MainWindow()
        self.window.show()
        self.application.processEvents()

    def tearDown(self):
        if self.serial_reply is not None:
            self.serial_reply.release.set()
        if self.endpoint is not None:
            self.endpoint.close()
        if self.window.worker is not None:
            self.window.worker.requestInterruption()
            self.assertTrue(wait_for(self.application, lambda: self.window.worker is None, 5))
        self.window.close()
        self.application.processEvents()
        for transport_patch in self.transport_patches:
            transport_patch.stop()
        self.directory.cleanup()

    def start_worker(self, mode):
        self.endpoint = RejectionEndpoint(mode)
        self.window.close()
        self.window = MainWindow(host="127.0.0.1", port=self.endpoint.port)
        self.window.show()
        self.window.set_file(self.path)
        captured = {}

        def create_worker(*args, **kwargs):
            worker = FlashWorker(*args, **kwargs)
            captured["result"] = QSignalSpy(worker.result)
            return worker

        with patch("src.window.FlashWorker", side_effect=create_worker):
            self.window.flash_button.click()
        return captured["result"]

    def select_serial(self):
        self.window.serial_input.setCurrentIndex(self.window.serial_input.findData(self.selected_device))

    def start_serial_worker(self, mode="nrc"):
        self.serial_reply = SerialRejection(mode)
        serial_patch = patch("src.window.DiagnosticSerial", side_effect=self.serial_reply.open)
        socket_patch = patch("src.window.DiagnosticSocket")
        self.serial_factory = serial_patch.start()
        self.socket_factory = socket_patch.start()
        self.transport_patches.extend((serial_patch, socket_patch))
        self.select_serial()
        self.window.set_file(self.path)
        self.window.flash_button.click()
        self.assertIsNotNone(self.window.worker)
        self.assertTrue(wait_for(self.application, self.serial_reply.received.is_set))

    def assert_restored_failure(self, spy):
        self.assertTrue(wait_for(self.application, lambda: self.window.worker is None))
        self.assertEqual(spy.count(), 1)
        self.assertFalse(spy.at(0)[0])
        self.assertTrue(self.window.browse_button.isEnabled())
        self.assertTrue(self.window.flash_button.isEnabled())
        self.assertEqual((self.window.progress.minimum(), self.window.progress.maximum()), (0, 100))
        self.assertEqual(self.window.progress.value(), 0)
        self.assertNotIn("Flash complete", self.window.log.toPlainText())
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_compact_english_layout_has_one_bin_row_and_no_manual_cpu_selector(self):
        self.assertEqual(self.window.windowTitle(), "Cluster OBD Flasher")
        self.assertEqual(self.application.style().objectName(), "fusion")
        self.assertEqual(self.window.findChildren(QComboBox), [self.window.serial_input])
        self.assertEqual(self.window.findChildren(QTabWidget), [])
        self.assertEqual(self.window.findChildren(QLineEdit), [self.window.file_input])
        self.assertEqual(self.window.findChildren(QPlainTextEdit), [self.window.log])
        self.assertEqual(self.window.findChildren(QProgressBar), [self.window.progress])
        self.assertEqual(
            [button.text() for button in self.window.findChildren(QPushButton)],
            ["Refresh", "Browse…", "Flash", "Read coding", "Write coding"],
        )
        self.assertTrue(self.window.file_input.isReadOnly() and self.window.log.isReadOnly())
        self.assertEqual(self.window.file_input.placeholderText(), "Select BIN file")
        self.assertEqual(self.window.serial_input.placeholderText(), "Select serial port")
        self.assertEqual(self.window.serial_input.currentIndex(), -1)
        self.assertIsNone(self.window.host)
        self.assertFalse(self.window.flash_button.isEnabled())
        self.assertFalse(self.window.read_coding_button.isEnabled() or self.window.write_coding_button.isEnabled())
        self.assertEqual(self.window.styleSheet(), "")
        self.assertEqual([group.title() for group in self.window.findChildren(QGroupBox)], ["Flashing", "Coding"])
        self.assertTrue(self.window.flashing_group.isAncestorOf(self.window.file_input))
        self.assertTrue(self.window.flashing_group.isAncestorOf(self.window.flash_button))
        self.assertTrue(self.window.coding_group.isAncestorOf(self.window.read_coding_button))
        self.assertTrue(self.window.coding_group.isAncestorOf(self.window.write_coding_button))
        self.assertIs(self.window.serial_input.parentWidget(), self.window.centralWidget())
        for size in ((640, 420), (420, 360)):
            self.window.resize(*size)
            self.application.processEvents()
            for widget in (
                self.window.serial_input,
                self.window.refresh_button,
                self.window.file_input,
                self.window.browse_button,
                self.window.progress,
                self.window.flash_button,
                self.window.read_coding_button,
                self.window.write_coding_button,
                self.window.flashing_group,
                self.window.coding_group,
                self.window.log,
            ):
                self.assertTrue(widget.isVisible())
                self.assertTrue(widget.parentWidget().rect().contains(widget.geometry()))
            buttons = (
                self.window.refresh_button,
                self.window.browse_button,
                self.window.flash_button,
                self.window.read_coding_button,
                self.window.write_coding_button,
            )
            self.assertEqual(len({button.width() for button in buttons}), 1)
            self.assertTrue(all(button.width() == button.minimumWidth() == button.maximumWidth() for button in buttons))
            self.assertLess(self.window.read_coding_button.width(), self.window.width() // 2)
            self.assertLessEqual(
                abs(
                    self.window.serial_input.geometry().center().y()
                    - self.window.refresh_button.geometry().center().y()
                ),
                1,
            )
            self.assertGreaterEqual(self.window.browse_button.x() - self.window.file_input.geometry().right(), 8)
            self.assertGreaterEqual(self.window.flash_button.x() - self.window.browse_button.geometry().right(), 8)
            self.assertGreaterEqual(
                self.window.write_coding_button.x() - self.window.read_coding_button.geometry().right(), 8
            )

    def test_coding_is_enabled_without_a_bin_and_cancel_does_not_open_a_connection(self):
        self.select_serial()
        self.assertTrue(self.window.read_coding_button.isEnabled() and self.window.write_coding_button.isEnabled())
        self.assertFalse(self.window.flash_button.isEnabled())
        with patch("src.window.QFileDialog.getSaveFileName", return_value=("", "")):
            self.window.read_coding_button.click()
        self.assertIsNone(self.window.worker)
        self.assertIsNone(self.window.path)

    def test_invalid_coding_file_is_rejected_before_opening_a_serial_port(self):
        trace = Path(self.directory.name) / "NETTODAT.MAN"
        trace.write_text("invalid file")
        self.select_serial()
        with (
            patch("src.window.QFileDialog.getOpenFileName", return_value=(str(trace), "")),
            patch("src.window.DiagnosticSerial") as serial_connection,
            patch("src.window.DiagnosticSocket") as socket_connection,
        ):
            self.window.write_coding_button.click()
            self.assertTrue(wait_for(self.application, lambda: self.window.worker is None))
            serial_connection.assert_not_called()
            socket_connection.assert_not_called()
        self.assertIn("Invalid NETTODAT record", self.window.log.toPlainText())
        self.assertTrue(self.window.read_coding_button.isEnabled() and self.window.write_coding_button.isEnabled())

    def test_read_coding_rejection_keeps_existing_file_and_locks_all_transfer_controls(self):
        self.endpoint = RejectionEndpoint()
        self.window.close()
        self.window = MainWindow(host="127.0.0.1", port=self.endpoint.port)
        output = Path(self.directory.name) / "NETTODAT.TRC"
        output.write_bytes(b"existing trace")
        with patch("src.window.QFileDialog.getSaveFileName", return_value=(str(output), "")):
            self.window.read_coding_button.click()
        self.assertIsInstance(self.window.worker, CodingWorker)
        for button in (
            self.window.browse_button,
            self.window.flash_button,
            self.window.read_coding_button,
            self.window.write_coding_button,
            self.window.refresh_button,
        ):
            self.assertFalse(button.isEnabled())
        self.assertTrue(wait_for(self.application, lambda: self.window.worker is None))
        self.assertEqual(self.endpoint.requests, [b"\x1a\x9b"])
        self.assertEqual(output.read_bytes(), b"existing trace")
        self.assertIn("NRC 0x22", self.window.log.toPlainText())
        self.assertNotIn("Coding saved", self.window.log.toPlainText())

    def test_serial_coding_write_uses_selected_port_and_reports_the_ecu_rejection(self):
        trace = Path(self.directory.name) / "NETTODAT.MAN"
        trace.write_text("M 00300001,0001,01,01\n")
        self.select_serial()
        self.serial_reply = SerialRejection()
        with (
            patch("src.window.DiagnosticSerial", side_effect=self.serial_reply.open),
            patch("src.window.DiagnosticSocket") as socket_connection,
            patch("src.window.QFileDialog.getOpenFileName", return_value=(str(trace), "")),
        ):
            self.window.write_coding_button.click()
            self.assertTrue(wait_for(self.application, self.serial_reply.received.is_set))
            self.serial_reply.release.set()
            self.assertTrue(wait_for(self.application, lambda: self.window.worker is None))
            socket_connection.assert_not_called()
        self.assertEqual(self.serial_reply.opened, [self.selected_device])
        self.assertEqual(self.serial_reply.requests, [b"\x1a\x9b"])
        self.assertTrue(self.serial_reply.closed)
        self.assertIn("NRC 0x22", self.window.log.toPlainText())

    def test_close_during_coding_read_interrupts_io_without_replacing_the_file(self):
        self.endpoint = RejectionEndpoint("hold")
        self.window.close()
        self.window = MainWindow(host="127.0.0.1", port=self.endpoint.port)
        self.window.show()
        output = Path(self.directory.name) / "NETTODAT.TRC"
        output.write_bytes(b"existing trace")
        with patch("src.window.QFileDialog.getSaveFileName", return_value=(str(output), "")):
            self.window.read_coding_button.click()
        self.assertTrue(wait_for(self.application, self.endpoint.received.is_set))
        self.window.close()
        self.assertTrue(wait_for(self.application, lambda: self.window.worker is None, 2))
        self.assertFalse(self.window.isVisible())
        self.assertEqual(output.read_bytes(), b"existing trace")
        self.assertIn("Stopped", self.window.log.toPlainText())

    def test_cli_applies_fusion_without_starting_a_worker(self):
        windows = []

        def create_window(*args, **kwargs):
            window = MainWindow(*args, **kwargs)
            windows.append(window)
            QTimer.singleShot(0, self.application.quit)
            return window

        self.application.setStyle("Windows")
        try:
            with patch("src.__main__.MainWindow", side_effect=create_window):
                self.assertEqual(entrypoint.main([str(self.path), "--port", "6801"]), 0)
            self.assertEqual(self.application.style().objectName(), "fusion")
            self.assertEqual(windows[0].path, self.path.resolve())
            self.assertIsNone(windows[0].worker)
            self.assertIsNone(windows[0].host)
            self.assertEqual(windows[0].serial_input.currentIndex(), -1)
            self.assertFalse(windows[0].flash_button.isEnabled())
        finally:
            for window in windows:
                window.close()
            self.application.setStyle("Fusion")

    def test_file_selection_and_cancel_keep_bytes_unchanged(self):
        self.select_serial()
        with patch("src.window.QFileDialog.getOpenFileName", return_value=(str(self.path), "")):
            self.window.browse_button.click()
        self.assertEqual(self.window.file_input.text(), str(self.path.resolve()))
        self.assertTrue(self.window.flash_button.isEnabled())
        with patch("src.window.QFileDialog.getOpenFileName", return_value=("", "")):
            self.window.browse_button.click()
        self.assertEqual(self.window.path, self.path.resolve())
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_missing_bin_reports_worker_error_and_restores_controls(self):
        self.select_serial()
        self.window.set_file(self.path)
        self.path.unlink()
        self.window.flash_button.click()
        self.assertTrue(wait_for(self.application, lambda: self.window.worker is None))
        self.assertTrue(self.window.browse_button.isEnabled() and self.window.flash_button.isEnabled())
        self.assertNotIn("Flash complete", self.window.log.toPlainText())
        self.assertIn(self.path.name, self.window.log.toPlainText())
        self.assertIn("Errno 2", self.window.log.toPlainText())

    def test_io_disconnect_restores_controls_without_success(self):
        spy = self.start_worker("eof")
        self.assertFalse(self.window.browse_button.isEnabled() or self.window.flash_button.isEnabled())
        self.assert_restored_failure(spy)
        self.assertEqual(self.endpoint.requests, [bytes.fromhex("1A80")])
        self.assertIn("closed", self.window.log.toPlainText().lower())
        self.assertIsNone(self.endpoint.error)

    def test_nrc_failure_restores_controls_and_keeps_progress_zero(self):
        spy = self.start_worker("nrc")
        self.assert_restored_failure(spy)
        self.assertEqual(self.endpoint.requests, [bytes.fromhex("1A80")])
        self.assertIn("NRC 0x22", self.window.log.toPlainText())
        self.assertIsNone(self.endpoint.error)

    def test_close_while_receive_is_blocked_interrupts_and_cleans_up(self):
        spy = self.start_worker("hold")
        self.assertTrue(wait_for(self.application, self.endpoint.received.is_set))
        heartbeat = []
        timer = QTimer()
        timer.setInterval(10)
        timer.timeout.connect(lambda: heartbeat.append(True))
        timer.start()
        try:
            self.assertTrue(wait_for(self.application, lambda: len(heartbeat) >= 3))
            self.window.close()
            self.assertTrue(self.window.closing)
            if self.window.worker is not None:
                self.assertTrue(self.window.worker.isInterruptionRequested())
            self.assertTrue(
                wait_for(self.application, lambda: self.window.worker is None, 2),
                "Closing must interrupt pending socket I/O instead of waiting for the ECU timeout",
            )
        finally:
            timer.stop()
        self.assertFalse(self.window.isVisible())
        self.assertEqual(spy.count(), 1)
        self.assertFalse(spy.at(0)[0])
        self.assertTrue(wait_for(self.application, self.endpoint.disconnected.is_set))
        self.assertNotIn("Flash complete", self.window.log.toPlainText())
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_serial_devices_require_selection_and_enumeration_never_opens_a_transport(self):
        self.window.set_file(self.path)
        self.assertFalse(self.window.flash_button.isEnabled())
        with patch("src.window.DiagnosticSerial") as serial_factory:
            with patch("src.window.DiagnosticSocket") as socket_factory:
                self.window.refresh_button.click()
                self.assertEqual(self.window.serial_input.currentIndex(), -1)
                self.assertEqual(
                    [self.window.serial_input.itemText(index) for index in range(self.window.serial_input.count())],
                    sorted(device.device for device in self.devices),
                )
                self.select_serial()
                self.assertTrue(self.window.flash_button.isEnabled())
                serial_factory.assert_not_called()
                socket_factory.assert_not_called()
        self.assertIsNone(self.window.worker)

    def test_refresh_preserves_device_path_and_clears_an_unplugged_selection(self):
        self.select_serial()
        self.window.set_file(self.path)
        self.comports.return_value = [SimpleNamespace(device="/dev/ttyUSB0"), self.devices[1]]
        self.window.refresh_button.click()
        self.assertEqual(self.window.serial_input.currentData(), self.selected_device)
        self.assertTrue(self.window.flash_button.isEnabled())
        self.comports.return_value = [SimpleNamespace(device="/dev/ttyUSB0")]
        self.window.refresh_button.click()
        self.assertEqual(self.window.serial_input.currentIndex(), -1)
        self.assertFalse(self.window.flash_button.isEnabled())
        self.assertEqual(self.window.path, self.path.resolve())
        self.comports.return_value = self.devices
        self.window.refresh_button.click()
        self.assertEqual(self.window.serial_input.currentIndex(), -1)

    def test_serial_worker_dispatches_only_to_the_selected_device_and_restores_controls(self):
        self.start_serial_worker()
        for control in (
            self.window.serial_input,
            self.window.refresh_button,
            self.window.browse_button,
            self.window.flash_button,
        ):
            self.assertFalse(control.isEnabled())
        calls = self.comports.call_count
        self.window.refresh_ports()
        self.assertEqual(self.comports.call_count, calls)
        self.serial_reply.release.set()
        self.assertTrue(wait_for(self.application, lambda: self.window.worker is None))
        self.assertEqual(self.serial_reply.opened, [self.selected_device])
        self.assertNotIn("timeout", self.serial_factory.call_args.kwargs)
        self.assertEqual(self.serial_reply.requests, [bytes.fromhex("1A80")])
        self.assertTrue(self.serial_reply.closed)
        self.socket_factory.assert_not_called()
        self.assertTrue(self.window.serial_input.isEnabled() and self.window.refresh_button.isEnabled())
        self.assertTrue(self.window.browse_button.isEnabled() and self.window.flash_button.isEnabled())
        self.assertIn("NRC 0x22", self.window.log.toPlainText())
        self.assertNotIn("Flash complete", self.window.log.toPlainText())
        self.assertEqual((self.window.progress.maximum(), self.window.progress.value()), (100, 0))

    def test_serial_unplug_failure_clears_the_port_without_enabling_flash(self):
        self.start_serial_worker("unplug")
        self.comports.return_value = []
        self.serial_reply.release.set()
        self.assertTrue(wait_for(self.application, lambda: self.window.worker is None))
        self.assertEqual(self.window.serial_input.currentIndex(), -1)
        self.assertTrue(self.window.serial_input.isEnabled() and self.window.refresh_button.isEnabled())
        self.assertTrue(self.window.browse_button.isEnabled())
        self.assertFalse(self.window.flash_button.isEnabled())
        self.assertTrue(self.serial_reply.closed)
        self.assertIn("Serial device disconnected", self.window.log.toPlainText())
        self.assertNotIn("Flash complete", self.window.log.toPlainText())
        self.socket_factory.assert_not_called()

    def test_close_while_serial_receive_is_blocked_interrupts_and_closes_the_connection(self):
        self.start_serial_worker()
        self.window.close()
        self.assertTrue(self.window.closing)
        self.assertTrue(wait_for(self.application, lambda: self.window.worker is None, 2))
        self.assertTrue(self.serial_reply.closed)
        self.assertFalse(self.window.isVisible())
        self.assertIn("Stopped", self.window.log.toPlainText())
        self.socket_factory.assert_not_called()

    def test_cli_preselects_an_enumerated_serial_device_without_starting_a_worker(self):
        windows = []

        def create_window(*args, **kwargs):
            window = MainWindow(*args, **kwargs)
            windows.append(window)
            QTimer.singleShot(0, self.application.quit)
            return window

        try:
            with patch("src.__main__.MainWindow", side_effect=create_window):
                self.assertEqual(entrypoint.main([str(self.path), "--serial", self.selected_device]), 0)
            self.assertEqual(windows[0].serial_input.currentData(), self.selected_device)
            self.assertTrue(windows[0].flash_button.isEnabled())
            self.assertIsNone(windows[0].worker)
            self.assertIsNone(windows[0].host)
        finally:
            for window in windows:
                window.close()

    def test_explicit_tcp_integration_mode_does_not_add_a_serial_entry(self):
        window = MainWindow(host="127.0.0.1", port=12345)
        try:
            window.set_file(self.path)
            window.show()
            self.application.processEvents()
            self.assertFalse(window.serial_input.isVisible() or window.refresh_button.isVisible())
            self.assertEqual(window.serial_input.count(), 0)
            self.assertTrue(window.flash_button.isEnabled())
            self.assertIsNone(window.worker)
        finally:
            window.close()


if __name__ == "__main__":
    unittest.main()
