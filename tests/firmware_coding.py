"""Read/write coding through the real Qt flasher and isolated firmware OBD gateway."""

import argparse
import hashlib
import json
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from PySide6.QtCore import QEventLoop
from PySide6.QtWidgets import QApplication

from src.coding import BLOCK_BY_DID, format_nettodat, merge_block, parse_nettodat
from src.custom_coding import format_custom_coding
from src.window import MainWindow as FlasherWindow


def wait_for(application, condition, message, timeout=120):
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() >= deadline:
            raise TimeoutError(message)
        application.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 5)
        time.sleep(0.001)
    application.processEvents()


def blocks_from_trace(path):
    result = {}
    for entry in parse_nettodat(path.read_text(encoding="ascii")):
        data = result.setdefault(entry.address >> 8, bytearray())
        assert entry.mask == 0xFF and entry.address & 0xFF == len(data)
        data.append(entry.value)
    return {did: bytes(data) for did, data in result.items()}


def check(emulator, firmware, eeprom, result_path):
    sys.path.insert(0, str(emulator))
    from ui.native import Engine
    from ui.window import MainWindow as EmulatorWindow

    application = QApplication.instance() or QApplication([])
    application.setStyle("Fusion")
    application.setQuitOnLastWindowClosed(False)
    original_flash = firmware.read_bytes()
    original_eeprom = eeprom.read_bytes()
    result = {"firmware": firmware.name, "completed": False}
    with tempfile.TemporaryDirectory(prefix="cluster-coding-integration-") as temporary:
        root = Path(temporary)
        flash_copy = root / "firmware.bin"
        eeprom_copy = root / "eeprom.bin"
        flash_copy.write_bytes(original_flash)
        eeprom_copy.write_bytes(original_eeprom)
        emulator_window = EmulatorWindow(Engine())
        flasher_window = None

        def transfer(path, write=False):
            dialog = "getOpenFileName" if write else "getSaveFileName"
            with patch(f"src.window.QFileDialog.{dialog}", return_value=(str(path), "")):
                button = flasher_window.write_coding_button if write else flasher_window.read_coding_button
                button.click()
            assert flasher_window.worker is not None
            worker = flasher_window.worker
            outcome = []
            worker.result.connect(lambda success, message: outcome.append((success, message)))
            wait_for(application, lambda: flasher_window.worker is None, "Coding worker did not finish")
            wait_for(application, lambda: not service.active, "OBD gateway did not release ownership")
            assert outcome and outcome[-1][0], (outcome, flasher_window.log.toPlainText(), service.last_error)
            assert flasher_window.progress.value() == flasher_window.progress.maximum()
            assert flasher_window.read_coding_button.isEnabled() and flasher_window.write_coding_button.isEnabled()
            assert flasher_window.path is None and not flasher_window.flash_button.isEnabled()
            print(outcome[-1][1], flush=True)

        try:
            assert emulator_window.load_files(flash_copy, eeprom_copy), emulator_window.message.text()
            engine = emulator_window.engine
            emulator_window.show()
            service = emulator_window.start_obd(port=0)
            flasher_window = FlasherWindow(host="127.0.0.1", port=service.port)
            flasher_window.show()
            result["chip"] = engine.chip
            first = root / "NETTODAT.TRC"
            transfer(first)
            before = blocks_from_trace(first)
            result["read_blocks"] = len(before)
            assert len(before) == (16 if engine.firmware.custom_coding else 15)
            assert engine.state()["rom_writes"] == 0
            assert eeprom_copy.read_bytes() == original_eeprom

            mask = 1
            value = (before[0x3000][1] ^ mask) & mask
            text = f"M 00300001,0001,{mask:02X},{value:02X}\r\n"
            if engine.firmware.custom_coding:
                text += format_custom_coding(
                    engine="dde509", transmission="gke194", gear_frame=False, coolant=True, transmission_oil=True
                )
            entries = parse_nettodat(text)
            changed = {}
            for entry in entries:
                changed.setdefault(entry.address >> 8, []).append(entry)
            expected = {did: merge_block(BLOCK_BY_DID[did], before[did], selected) for did, selected in changed.items()}
            if engine.firmware.custom_coding:
                text = format_nettodat({**before, **expected})
                complete_entries = parse_nettodat(text)
                expected = {
                    did: merge_block(
                        BLOCK_BY_DID[did], original, [entry for entry in complete_entries if entry.address >> 8 == did]
                    )
                    for did, original in before.items()
                }
            input_path = root / "NETTODAT.MAN"
            input_bytes = text.encode("ascii")
            input_path.write_bytes(input_bytes)
            reset_before = engine.state()["software_resets"]
            transfer(input_path, write=True)
            result["reset_before"] = reset_before
            result["reset_after"] = engine.state()["software_resets"]
            assert engine.state()["software_resets"] > reset_before
            assert engine.eeprom_bytes()[0x20:0x32] == expected[0x3000], result
            if 0x3F00 in expected:
                assert engine.eeprom_bytes()[0x333:0x33A] == expected[0x3F00]
                assert engine.read_memory(0x2F88, 4) == bytes([1, 1, 6, 0])
            assert input_path.read_bytes() == input_bytes
            second = root / "AFTER.TRC"
            transfer(second)
            after = blocks_from_trace(second)
            assert after == {**before, **expected}
            assert engine.state()["rom_writes"] == 0
            assert engine.can_repeat_state()["enabled"]
            assert engine.can_repeat_state()["emitted"] > 0
            assert service.last_error == ""
            result.update(
                completed=True,
                reset_verified=True,
                eeprom_readback_verified=True,
                unchanged_blocks_verified=True,
                written_dids=[f"{did:04X}" for did, data in expected.items() if data != before[did]],
                rom_writes=engine.state()["rom_writes"],
                gateway_error=service.last_error,
                firmware_sha256=hashlib.sha256(original_flash).hexdigest(),
            )
        finally:
            if flasher_window is not None:
                if flasher_window.worker is not None:
                    flasher_window.worker.requestInterruption()
                    wait_for(application, lambda: flasher_window.worker is None, "Coding worker did not stop", 10)
                flasher_window.close()
            if emulator_window.obd_service is not None:
                emulator_window.obd_service.close()
            emulator_window.close()
            assert firmware.read_bytes() == original_flash and flash_copy.read_bytes() == original_flash
            assert eeprom.read_bytes() == original_eeprom
            result["source_images_unchanged"] = True
            result_path.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("emulator", type=Path)
    parser.add_argument("firmware", type=Path)
    parser.add_argument("eeprom", type=Path)
    parser.add_argument("result", type=Path)
    arguments = parser.parse_args()
    check(arguments.emulator, arguments.firmware, arguments.eeprom, arguments.result)
