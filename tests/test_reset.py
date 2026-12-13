"""The original cluster reset handler transmits a one-byte positive response."""

import unittest

from src.jobs import Jobs
from test_jobs import Connection


class ResetTests(unittest.TestCase):
    def test_reset_accepts_the_original_single_byte_response(self):
        connection = Connection([b"\x51"])
        self.assertEqual(Jobs(connection, lambda _: None).reset(), b"")
        self.assertEqual(connection.requests, [b"\x11\x01"])


if __name__ == "__main__":
    unittest.main()
