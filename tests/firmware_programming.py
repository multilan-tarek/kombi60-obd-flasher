"""Optional complete programming check against original firmware in the emulator."""

import argparse
import hashlib
import json
import sys
import tempfile
import threading
import time
from pathlib import Path

from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtWidgets import QApplication

from src.programming import FlashSession
from src.profiles import profile_from_reference
from src.transport import DiagnosticSocket


def check(emulator, firmware, eeprom, result_path, timeout=900):
    sys.path.insert(0, str(emulator))
    from ui.native import Engine
    from ui.window import MainWindow

    application = QApplication.instance() or QApplication([])
    application.setStyle("Fusion")
    data = firmware.read_bytes()
    source_eeprom = eeprom.read_bytes()
    profile = profile_from_reference(data[:7])
    result = {"chip": profile.chip, "completed": False, "erase_verified": False}
    erased = threading.Event()
    programmed = threading.Event()
    continue_transfer = threading.Event()
    continue_completion = threading.Event()
    finished = threading.Event()
    progress = []
    messages = []
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="cluster-flasher-integration-") as temporary:
        root = Path(temporary)
        flash_copy = root / "firmware.bin"
        eeprom_copy = root / "eeprom.bin"
        flash_copy.write_bytes(data)
        eeprom_copy.write_bytes(source_eeprom)
        engine = Engine(profile=profile.chip)
        window = MainWindow(engine)
        worker = None

        def read_full_flash():
            return b"".join(
                engine.read_memory(address, min(0x10000, end - address))
                for start, end in profile.flash_regions
                for address in range(start, end, 0x10000)
            )

        def report(done, total):
            progress.append((done, total))
            if total and (done == 0 or done == total or done // 32768 > (done - 192) // 32768):
                print(f"Transferred {done}/{total} bytes", flush=True)
            if done == 0 and total:
                erased.set()
                if not continue_transfer.wait(30):
                    raise TimeoutError("The erase readback check did not finish")
            if done == total and total and not programmed.is_set():
                programmed.set()
                if not continue_completion.wait(30):
                    raise TimeoutError("The program readback check did not finish")

        def log(message):
            messages.append(message)
            if message != "FLASH_SCHREIBEN_XXL":
                print(message, flush=True)

        def run():
            try:
                with DiagnosticSocket(port=service.port, interrupted=finished.is_set) as connection:
                    FlashSession(connection, log, report, interrupted=lambda: finished.is_set()).program(data)
                result["completed"] = True
            except BaseException as error:
                result["error"] = str(error)
            finally:
                finished.set()

        try:
            assert window.load_files(flash_copy, eeprom_copy, chip=profile.chip), window.message.text()
            original_flash = read_full_flash()
            window.show()
            service = window.start_obd(port=0)
            worker = threading.Thread(target=run)
            worker.start()
            loop = QEventLoop()
            monitor = QTimer()
            monitor_errors = []

            def inspect():
                try:
                    if erased.is_set() and not continue_transfer.is_set():
                        for address, payload in FlashSession.bank_ranges(profile.segments(data)):
                            assert engine.read_memory(address, len(payload)) == b"\xff" * len(payload)
                        result["erase_verified"] = True
                        continue_transfer.set()
                    if programmed.is_set() and not continue_completion.is_set():
                        for address, payload in FlashSession.bank_ranges(profile.segments(data)):
                            assert engine.read_memory(address, len(payload)) == payload
                        result["program_readback_verified"] = True
                        assert read_full_flash() == original_flash
                        result["bootloader_preserved"] = True
                        continue_completion.set()
                    if time.monotonic() - started > timeout:
                        raise TimeoutError("Programming integration timed out")
                except BaseException as error:
                    monitor_errors.append(error)
                    finished.set()
                if finished.is_set():
                    loop.quit()

            monitor.timeout.connect(inspect)
            monitor.start(10)
            loop.exec()
            monitor.stop()
            if monitor_errors:
                raise monitor_errors[0]
            worker.join(10)
            if worker.is_alive():
                raise RuntimeError("The programming client did not stop")
            if result["completed"]:
                for address, payload in FlashSession.bank_ranges(profile.segments(data)):
                    assert engine.read_memory(address, len(payload)) == payload
                result["program_readback_verified"] = True
                assert read_full_flash() == original_flash
                result["bootloader_preserved"] = True
            result["state"] = engine.state()
            result["gateway_error"] = service.last_error
            result["native_error"] = engine.error()
            result["window_message"] = window.message.text()
            result["last_progress"] = progress[-1] if progress else None
            result["acknowledged_transfers"] = messages.count("FLASH_SCHREIBEN_XXL")
            result["jobs"] = [message for message in messages if message != "FLASH_SCHREIBEN_XXL"]
            result["source_files_unchanged"] = (
                firmware.read_bytes() == data
                and flash_copy.read_bytes() == data
                and eeprom.read_bytes() == source_eeprom
                and eeprom_copy.read_bytes() == source_eeprom
            )
            assert result["source_files_unchanged"]
            result["firmware_sha256"] = hashlib.sha256(data).hexdigest()
            result["elapsed_seconds"] = round(time.monotonic() - started, 2)
        finally:
            finished.set()
            continue_transfer.set()
            continue_completion.set()
            window.close()
            if worker is not None:
                worker.join(5)
            result_path.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)
    if not result["completed"] or not result["erase_verified"]:
        raise RuntimeError(result.get("error", "Programming was not verified"))


def main():
    parser = argparse.ArgumentParser(description="Original-firmware emulator programming check")
    parser.add_argument("emulator", type=Path)
    parser.add_argument("firmware", type=Path)
    parser.add_argument("eeprom", type=Path)
    parser.add_argument("result", type=Path)
    arguments = parser.parse_args()
    check(arguments.emulator, arguments.firmware, arguments.eeprom, arguments.result)


if __name__ == "__main__":
    main()
