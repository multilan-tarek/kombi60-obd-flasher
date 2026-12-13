"""Known 10FLASH telegrams and actual ECU rejection semantics."""

import unittest
from collections import deque
from unittest.mock import patch

from src.jobs import FlashTimes, Jobs


class Connection:
    def __init__(self, replies):
        self.replies = deque(replies)
        self.requests = []
        self.timeout = 30

    def request(self, request, **kwargs):
        self.requests.append(request)
        response = self.replies.popleft()
        if isinstance(response, BaseException):
            raise response
        return response


class JobTests(unittest.TestCase):
    def test_live_identification_and_parameters(self):
        connection = Connection(
            [
                bytes.fromhex("5A80000009126659030606E048552005041310000D9E495004030300000000"),
                b"\x62\x25\x02" + b"0109N21" * 3,
                bytes.fromhex("622501204002"),
                bytes.fromhex("62250600C1"),
                bytes.fromhex("710A01"),
            ]
        )
        jobs = Jobs(connection, lambda _: None)
        profile, _ = jobs.identify()
        self.assertEqual(profile.chip, "M90F394H")
        self.assertEqual(jobs.times(), FlashTimes(32, 64, 2, 0))
        self.assertEqual(jobs.block_length(), 192)
        self.assertEqual(jobs.programming_status(), 1)
        self.assertEqual(
            connection.requests, [bytes.fromhex(value) for value in ("1A80", "222502", "222501", "222506", "310A")]
        )

    def test_ecu_rejection_stops_the_job(self):
        connection = Connection([bytes.fromhex("7F1022")])
        with self.assertRaisesRegex(RuntimeError, "NRC 0x22"):
            Jobs(connection, lambda _: None).programming_mode()
        self.assertEqual(connection.requests, [bytes.fromhex("1085")])

    def test_standard_memory_job_fields(self):
        self.assertEqual(Jobs.memory_request(0x31, 0xFBC000, 0x40000), bytes.fromhex("3102FBC00006040000"))
        self.assertEqual(Jobs.memory_request(0x34, 0xFBC000, 0x40000), bytes.fromhex("34FBC0000600040000"))
        self.assertEqual(Jobs.memory_request(0x37, 0xFBC000, 0x40000), bytes.fromhex("37FBC0000600040000"))

    def test_transfer_has_no_uds_counter_and_requires_acknowledged_count(self):
        connection = Connection([bytes.fromhex("76000101"), bytes.fromhex("76000301")])
        jobs = Jobs(connection, lambda _: None)
        jobs.transfer(bytes.fromhex("11223344"), 1)
        self.assertEqual(connection.requests[0], bytes.fromhex("3611223344"))
        with self.assertRaisesRegex(RuntimeError, "different block count"):
            jobs.transfer(bytes.fromhex("5566"), 2)

    def test_signature_is_a_cluster_job(self):
        connection = Connection([bytes.fromhex("7F3133")])
        with self.assertRaisesRegex(RuntimeError, "NRC 0x33"):
            Jobs(connection, lambda _: None).signature()
        self.assertEqual(connection.requests, [bytes.fromhex("310902")])

    def test_incomplete_erase_repeats_the_original_job(self):
        connection = Connection([bytes.fromhex("7F3123"), bytes.fromhex("710201")])
        with patch("src.jobs.time.monotonic", side_effect=range(100)):
            Jobs(connection, lambda _: None).erase(0xF90000, 0x5A000)
        self.assertEqual(connection.requests, [bytes.fromhex("3102F900000605A000")] * 2)

    def test_incomplete_routine_retries_a_later_missing_response(self):
        connection = Connection([bytes.fromhex("7F3123"), TimeoutError("No response"), bytes.fromhex("710201")])
        with patch("src.jobs.time.monotonic", side_effect=range(100)):
            Jobs(connection, lambda _: None).erase(0xF90000, 0x5A000)
        self.assertEqual(connection.requests, [bytes.fromhex("3102F900000605A000")] * 3)

    def test_initial_missing_response_is_not_hidden_by_routine_retries(self):
        connection = Connection([TimeoutError("No response")])
        with self.assertRaisesRegex(TimeoutError, "No response"):
            Jobs(connection, lambda _: None).erase(0xF90000, 0x5A000)
        self.assertEqual(len(connection.requests), 1)

    def test_serial_and_challenge_keep_the_original_payload(self):
        connection = Connection([b"\x5a\x89" + b"000011835", bytes.fromhex("71071027406220159963")])
        jobs = Jobs(connection, lambda _: None)
        self.assertEqual(jobs.serial_number(), "000011835")
        self.assertEqual(jobs.request_authentication(3, 0x6E27D4A9), bytes.fromhex("1027406220159963"))
        self.assertEqual(connection.requests, [bytes.fromhex("1A89"), bytes.fromhex("3107036E27D4A9")])


if __name__ == "__main__":
    unittest.main()
