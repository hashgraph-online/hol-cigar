import json
import unittest
from unittest.mock import patch

from cigar_sdk import LocalBrokerConnection, LocalBrokerError, LocalContextClient
from cigar_sdk._json_frame import FrameEncodingError, encode_frame


class JsonFrameTests(unittest.TestCase):
    def test_deadline_expires_between_validation_and_negotiation(self) -> None:
        client = LocalContextClient(LocalBrokerConnection(1, "e" * 64, "a" * 64))
        with (
            patch("cigar_sdk.broker._remaining", side_effect=TimeoutError),
            patch.object(client, "capabilities") as capability,
        ):
            with self.assertRaises(LocalBrokerError) as raised:
                client.compile({"selection_policy": "ranked", "query": "x"})
            self.assertEqual(raised.exception.code, "Timeout")
            self.assertFalse(raised.exception.dispatched)
            capability.assert_not_called()

    def test_negotiation_unknown_is_preserved_without_retry(self) -> None:
        client = LocalContextClient(LocalBrokerConnection(1, "e" * 64, "a" * 64))
        unknown = LocalBrokerError("Transport", dispatched=None)
        with patch.object(client, "capabilities", side_effect=unknown) as capability:
            with self.assertRaises(LocalBrokerError) as raised:
                client.compile({"selection_policy": "ranked", "query": "x"})
            self.assertIs(raised.exception, unknown)
            self.assertIsNone(raised.exception.dispatched)
            self.assertEqual(capability.call_count, 1)
            self.assertIsNone(client._capabilities)

    def test_supported_wire_matches_legacy(self) -> None:
        shared = [None, True, False, 1, -1, 1.0, -0.0, 1e-20, '"\\\n\t😀']
        value = {"a": shared, "b": shared, "empty": {}, "tuple": (1, 2)}
        expected = json.dumps(value, allow_nan=False, ensure_ascii=False, separators=(",", ":")).encode()
        self.assertEqual(encode_frame(value, len(expected), lambda: None), expected)
        with self.assertRaises(FrameEncodingError) as raised:
            encode_frame(value, len(expected) - 1, lambda: None)
        self.assertEqual(raised.exception.code, "LimitExceeded")

    def test_large_string_rejected_without_whole_encoding(self) -> None:
        with self.assertRaises(FrameEncodingError) as raised:
            encode_frame({"a": "x" * 100_000}, 100, lambda: None)
        self.assertEqual(raised.exception.code, "LimitExceeded")

    def test_cycles_and_custom_hooks_refused(self) -> None:
        cycle: list[object] = []
        cycle.append(cycle)

        class Hook(dict):
            def items(self):
                self.fail = True
                raise AssertionError("hook")

        for value in (cycle, Hook(a=1), float("nan")):
            with self.assertRaises(FrameEncodingError):
                encode_frame(value, 100, lambda: None)

    def test_poll_error_preserved(self) -> None:
        def poll() -> None:
            raise TimeoutError

        with self.assertRaises(TimeoutError):
            encode_frame({}, 100, poll)
