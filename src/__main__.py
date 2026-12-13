"""Launch Cluster OBD Flasher."""

import argparse
import sys
from pathlib import Path

from PySide6.QtWidgets import QApplication

from .window import MainWindow


def main(argv=None):
    parser = argparse.ArgumentParser(description="Cluster OBD Flasher")
    parser.add_argument("bin", nargs="?", type=Path)
    transport = parser.add_mutually_exclusive_group()
    transport.add_argument("--serial", help="Serial device path")
    transport.add_argument("--host", help="TCP host for integration tests")
    parser.add_argument("--port", default=6801, type=int, help="TCP port for integration tests")
    arguments = parser.parse_args(argv)
    if not 1 <= arguments.port <= 65535:
        parser.error("Port must be between 1 and 65535")

    application = QApplication.instance() or QApplication(sys.argv[:1])
    application.setApplicationName("Cluster OBD Flasher")
    application.setOrganizationName("Cluster")
    application.setStyle("Fusion")
    window = MainWindow(arguments.host, arguments.port, serial_port=arguments.serial)
    if arguments.bin:
        window.set_file(arguments.bin)
    window.show()
    window.raise_()
    window.activateWindow()
    return application.exec()


if __name__ == "__main__":
    raise SystemExit(main())
