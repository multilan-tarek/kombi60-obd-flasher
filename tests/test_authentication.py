import tempfile
import os
import subprocess
import sys
import threading
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from src import authentication


class AuthenticationTests(unittest.TestCase):
    def test_normal_job_flow_and_zero_based_serial(self):
        calls = []

        class Provider:
            @staticmethod
            def nonce():
                calls.append("nonce")
                return b"abcd"

            @staticmethod
            def response(family, user_id, stg_id, seed):
                calls.append((family, user_id, stg_id, seed))
                return b"\xaa" * 68

        class Jobs:
            interrupted = staticmethod(lambda: False)

            @staticmethod
            def serial_number():
                calls.append("serial")
                return "000011835"

            @staticmethod
            def request_authentication(level, user_id):
                calls.append((level, user_id))
                return b"\x55" * 8

            @staticmethod
            def authenticate(response):
                calls.append(("release", len(response)))
                return b"\x01"

        for generation, family in ((1, b"KOMB60"), (2, b"KOMB60"), (3, b"KOMBI6")):
            calls.clear()
            with patch.object(authentication, "WinKfpProvider", return_value=Provider()):
                authentication.authenticate(Jobs(), types.SimpleNamespace(generation=generation))
            self.assertEqual(
                calls, ["serial", "nonce", (3, 0x61626364), (family, b"abcd", b"1835", b"\x55" * 8), ("release", 68)]
            )

    def test_cluster_rejection_is_not_reported_as_success(self):
        jobs = types.SimpleNamespace(
            interrupted=lambda: False,
            serial_number=lambda: "000011835",
            request_authentication=lambda level, user_id: b"\x55" * 8,
            authenticate=lambda response: b"\x02",
        )
        provider = types.SimpleNamespace(nonce=lambda: b"abcd", response=lambda *args: b"\xaa" * 68)
        with patch.object(authentication, "WinKfpProvider", return_value=provider):
            with self.assertRaisesRegex(RuntimeError, "did not accept"):
                authentication.authenticate(jobs, types.SimpleNamespace(generation=1))

    def test_input_format_rejection_prevents_provider_execution(self):
        provider = object.__new__(authentication.WinKfpProvider)
        provider._call = lambda *args: self.fail("Invalid inputs reached the native provider")
        for args in (
            (b"OTHER", b"abcd", b"1835", b"\x55" * 8),
            (b"KOMB60", b"abc", b"1835", b"\x55" * 8),
            (b"KOMB60", b"abcd", b"too-long-id", b"\x55" * 8),
            (b"KOMB60", b"abcd", b"1835", b"\x55" * 7),
        ):
            with self.assertRaisesRegex(RuntimeError, "invalid format"):
                provider.response(*args)

    def test_opaque_catalog_copy_and_transient_files_are_owned(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider = object.__new__(authentication.WinKfpProvider)
            provider.executable = root / "original.exe"
            provider.catalog = root / "original-catalog.as2"
            provider.catalog.write_bytes(b"opaque test catalog")
            provider.runtime = root

            def run(body, directory):
                self.assertEqual(body[:4], b"CLP1")
                self.assertEqual((directory / "SGIDC.as2").read_bytes(), b"opaque test catalog")
                (directory / "response.bin").write_bytes(b"transient")
                return b"abcd"

            provider._run = run
            self.assertEqual(provider.nonce(), b"abcd")
            self.assertEqual(list(root.glob("auth-*")), [])
            self.assertEqual(provider.catalog.read_bytes(), b"opaque test catalog")

    def test_running_helper_is_stopped_promptly(self):
        provider = object.__new__(authentication.WinKfpProvider)
        provider.environment = dict(os.environ)
        stopped = threading.Event()
        provider.interrupted = stopped.is_set
        timer = threading.Timer(0.2, stopped.set)
        timer.start()
        start = time.monotonic()
        try:
            with self.assertRaisesRegex(RuntimeError, "Stopped"):
                provider._execute([sys.executable, "-c", "import time; time.sleep(30)"])
        finally:
            timer.cancel()
        self.assertLess(time.monotonic() - start, 1.5)

    def test_initializer_timeout_terminates_only_owned_process(self):
        provider = object.__new__(authentication.WinKfpProvider)
        provider.environment = dict(os.environ)
        provider.interrupted = lambda: False
        start = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            provider._execute([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.2)
        self.assertLess(time.monotonic() - start, 1.5)


if __name__ == "__main__":
    unittest.main()
