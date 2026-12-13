"""Call the original WinKFP authentication provider in an isolated Wine process."""

import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROVIDER_NAME = "provider_runner.exe"
BOTTLE_NAME = "cluster-flash-provider"
CROSSOVER_ROOT = Path("/Applications/CrossOver.app/Contents/SharedSupport/CrossOver")


def find_executable():
    configured = os.environ.get("CLUSTER_WINKFP_EXE")
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file():
            return candidate.resolve()
        raise RuntimeError("CLUSTER_WINKFP_EXE does not point to winkfpt.exe")

    bottles = Path.home() / "Library/Application Support/CrossOver/Bottles"
    for candidate in sorted(bottles.glob("*/drive_c/EC-APPS/NFS/BIN/winkfpt.exe")):
        if candidate.is_file():
            return candidate.resolve()
    wine_prefix = Path(os.environ.get("WINEPREFIX", str(Path.home() / ".wine")))
    candidate = wine_prefix / "drive_c/EC-APPS/NFS/BIN/winkfpt.exe"
    if candidate.is_file():
        return candidate.resolve()
    raise RuntimeError("The original WinKFP provider was not found; set CLUSTER_WINKFP_EXE to winkfpt.exe")


def find_catalog(executable):
    configured = os.environ.get("CLUSTER_SPDATEN_ROOT")
    if configured:
        root = Path(configured).expanduser()
        for candidate in (root / "data/gdaten/SGIDC.as2", root / "DATA/gdaten/SGIDC.as2", root / "SGIDC.as2"):
            if candidate.is_file():
                return candidate.resolve()
        raise RuntimeError("CLUSTER_SPDATEN_ROOT does not contain data/gdaten/SGIDC.as2")
    for candidate in (
        executable.parent.parent / "DATA/gdaten/SGIDC.as2",
        executable.parent.parent / "data/gdaten/SGIDC.as2",
    ):
        if candidate.is_file():
            return candidate.resolve()
    raise RuntimeError("The WinKFP SGIDC.as2 catalog was not found; set CLUSTER_SPDATEN_ROOT")


def runtime_directory():
    configured = os.environ.get("CLUSTER_FLASHER_RUNTIME")
    if configured:
        return Path(configured).expanduser().resolve()
    if sys.platform == "darwin":
        return Path.home() / "Library/Caches/cluster-flasher/provider"
    return Path(os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache"))) / "cluster-flasher/provider"


def windows_path(path):
    return "Z:" + str(Path(path).resolve()).replace("/", "\\")


class WinKfpProvider:
    def __init__(self, executable=None, catalog=None, helper=None, runtime=None, interrupted=lambda: False):
        self.interrupted = interrupted
        if self.interrupted():
            raise RuntimeError("Stopped")
        self.executable = Path(executable).resolve() if executable else find_executable()
        self.catalog = Path(catalog).resolve() if catalog else find_catalog(self.executable)
        self.helper = Path(helper).resolve() if helper else Path(__file__).with_name(PROVIDER_NAME)
        self.runtime = Path(runtime).resolve() if runtime else runtime_directory()
        self.runtime.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not self.executable.is_file() or not self.catalog.is_file() or not self.helper.is_file():
            raise RuntimeError("The original WinKFP executable, catalog or provider runner is missing")

        self.environment = dict(os.environ)
        if sys.platform == "darwin" and (CROSSOVER_ROOT / "bin/wine").is_file():
            self.wine = str(CROSSOVER_ROOT / "bin/wine")
            self.crossover = True
            self.environment.update(
                CX_ROOT=str(CROSSOVER_ROOT),
                CX_BOTTLE_PATH=str(self.runtime / "bottles"),
                CX_DEBUGMSG="-all",
            )
            self._create_crossover_prefix()
        else:
            self.wine = shutil.which("wine")
            self.crossover = False
            if not self.wine:
                raise RuntimeError("Wine is required to run the original WinKFP provider")
            self.environment.update(WINEPREFIX=str(self.runtime / "wine"), WINEARCH="win32", WINEDEBUG="-all")

    @staticmethod
    def _stop_process(process):
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.communicate(timeout=0.5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate(timeout=0.5)

    def _execute(self, command, directory=None, timeout=60):
        if self.interrupted():
            raise RuntimeError("Stopped")
        process = subprocess.Popen(
            command,
            cwd=directory,
            env=self.environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        deadline = time.monotonic() + timeout
        try:
            while True:
                if self.interrupted():
                    raise RuntimeError("Stopped")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                try:
                    stdout, stderr = process.communicate(timeout=min(0.1, remaining))
                except subprocess.TimeoutExpired:
                    continue
                return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
        except BaseException:
            self._stop_process(process)
            raise

    def _create_crossover_prefix(self):
        bottle = self.runtime / "bottles" / BOTTLE_NAME
        ready = bottle / ".cluster-flasher-ready"
        if ready.is_file():
            return
        (self.runtime / "bottles").mkdir(exist_ok=True, mode=0o700)
        if (bottle / "drive_c").is_dir():
            command = [self.wine, "--bottle", BOTTLE_NAME, "--update-only", "--no-gui"]
        else:
            command = [
                str(CROSSOVER_ROOT / "bin/cxbottle"),
                "--bottle",
                BOTTLE_NAME,
                "--create",
                "--template",
                "win10",
                "--param",
                "Bottle:MenuMode=ignore",
                "--param",
                "Bottle:AssocMode=ignore",
                "--description",
                "Cluster flasher provider",
            ]
        try:
            result = self._execute(command, timeout=120)
        except subprocess.TimeoutExpired:
            raise RuntimeError("The isolated WinKFP runtime did not initialize in time") from None
        if result.returncode:
            raise RuntimeError(f"The isolated WinKFP runtime could not initialize (exit {result.returncode})")
        ready.touch()

    def _run(self, body, directory):
        command = [self.wine]
        if self.crossover:
            command.extend(["--bottle", BOTTLE_NAME, "--no-update", "--no-gui", "--no-convert"])
        command.append(str(self.helper))
        request = directory / "request.bin"
        output = directory / "response.bin"
        request.write_bytes(body)
        try:
            result = self._execute(command, directory=directory, timeout=60)
        except subprocess.TimeoutExpired:
            raise RuntimeError("The original WinKFP provider did not respond in time") from None
        if result.returncode:
            failures = {
                80: "could not load the original executable",
                81: "could not bind a required Windows function",
                82: "could not bind the original provider image",
                83: "could not initialize its heap",
                84: "could not initialize its thread runtime",
                85: "could not initialize its file runtime",
                86: "received an invalid runner request",
                87: "could not access the catalog directory",
                88: "received an unsupported runner operation",
                89: "could not return its response",
                90: "requested an unsupported Windows dependency",
                91: "raised an exception in the original executable",
                92: "could not apply the original PE relocation data",
                93: "could not complete its static runtime initialization",
            }
            reason = failures.get(result.returncode, f"failed with exit {result.returncode}")
            raise RuntimeError(f"The original WinKFP provider {reason}")
        if not output.is_file():
            raise RuntimeError("The original WinKFP provider returned no response")
        reply = output.read_bytes()
        if len(reply) < 8:
            raise RuntimeError("The original WinKFP provider returned a truncated response")
        status, length = struct.unpack_from("<ii", reply)
        if status:
            raise RuntimeError(f"The original WinKFP provider rejected the request (status {status})")
        if not 0 <= length <= 264 or len(reply) != length + 8:
            raise RuntimeError("The original WinKFP provider returned an invalid response length")
        return reply[8:]

    def _call(self, operation, family=b"", user_id=b"", stg_id=b"", seed=b""):
        with tempfile.TemporaryDirectory(prefix="auth-", dir=self.runtime) as temporary:
            directory = Path(temporary)
            shutil.copyfile(self.catalog, directory / "SGIDC.as2")
            executable = windows_path(self.executable).encode("utf-16-le") + b"\0\0"
            catalog = windows_path(directory).encode("utf-16-le") + b"\0\0"
            sizes = struct.pack("<HH", len(executable) // 2 - 1, len(catalog) // 2 - 1)
            arguments = family.ljust(8, b"\0") + user_id.ljust(4, b"\0") + stg_id.ljust(8, b"\0") + seed.ljust(8, b"\0")
            body = operation + sizes + arguments + executable + catalog
            if len(body) > 16384:
                raise RuntimeError("The original WinKFP provider paths are too long")
            return self._run(body, directory)

    def nonce(self):
        value = self._call(b"CLP1")
        if len(value) != 4:
            raise RuntimeError("The original WinKFP provider returned an invalid user-ID length")
        return value

    def response(self, family, user_id, stg_id, seed):
        if family not in (b"KOMB60", b"KOMBI6") or len(user_id) != 4 or len(stg_id) > 8 or len(seed) != 8:
            raise RuntimeError("The WinKFP authentication inputs have an invalid format")
        response = self._call(b"CLH1", family, user_id, stg_id, seed)
        if len(response) != 68:
            raise RuntimeError("The original WinKFP provider returned an invalid authentication length")
        return response


def authenticate(jobs, profile):
    family = b"KOMBI6" if profile.generation == 3 else b"KOMB60"
    provider = WinKfpProvider(interrupted=jobs.interrupted)
    serial = jobs.serial_number()
    user_id = provider.nonce()
    seed = jobs.request_authentication(3, int.from_bytes(user_id, "big"))
    # The original IPO's midstr(serial, 5, 5) uses a zero-based offset and truncates at the end.
    response = provider.response(family, user_id, serial[5:10].encode("ascii"), seed)
    result = jobs.authenticate(response)
    del response
    if result != b"\x01":
        raise RuntimeError("The cluster did not accept normal WinKFP authentication")
