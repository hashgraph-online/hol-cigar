"""No-launch guards for opt-in original main-thread cancellation."""
from pathlib import Path
import subprocess
import threading
from typing import Any
import unittest
from unittest.mock import patch

import durable_update_ownership as ownership


class OwnedCancellationGuardTests(unittest.TestCase):
    def test_preset_event_refused_before_launch(self) -> None:
        event = threading.Event()
        event.set()
        with patch.object(subprocess, "Popen") as spawn:
            with self.assertRaisesRegex(ValueError, "^OriginalActorCancellationBeforeLaunch$"):
                ownership.run_actor([], b"", Path("/private/tmp"), cancellation_event=event, before_work=lambda *_: {})
            spawn.assert_not_called()

    def test_invalid_event_refused_before_launch(self) -> None:
        with patch.object(subprocess, "Popen") as spawn:
            with self.assertRaisesRegex(ValueError, "^RootSignedCancellationEventRequired$"):
                value: Any = object()
                ownership.run_actor([], b"", Path("/private/tmp"), cancellation_event=value, before_work=lambda *_: {})
            spawn.assert_not_called()

    def test_event_without_signed_gate_refused_before_launch(self) -> None:
        with patch.object(subprocess, "Popen") as spawn:
            with self.assertRaisesRegex(ValueError, "^RootSignedCancellationEventRequired$"):
                ownership.run_actor([], b"", Path("/private/tmp"), cancellation_event=threading.Event())
            spawn.assert_not_called()

    def test_non_main_event_refused_before_launch(self) -> None:
        failures: list[BaseException] = []
        def attempt() -> None:
            try:
                ownership.run_actor([], b"", Path("/private/tmp"), cancellation_event=threading.Event(), before_work=lambda *_: {})
            except BaseException as error:
                failures.append(error)
        with patch.object(subprocess, "Popen") as spawn:
            worker = threading.Thread(target=attempt)
            worker.start()
            worker.join(5)
            self.assertFalse(worker.is_alive())
            spawn.assert_not_called()
        self.assertEqual(len(failures), 1)
        self.assertIsInstance(failures[0], ValueError)
        self.assertEqual(str(failures[0]), "MainThreadOwnedCancellationRequired")


if __name__ == "__main__":
    unittest.main()
