import signal
import tempfile
import unittest
from unittest.mock import Mock, patch

from cases import Harness


class ProcessCleanupTest(unittest.TestCase):
    def test_interrupt_during_spawn_stops_and_reaps_child(self):
        child = Mock(pid=12345)
        with tempfile.TemporaryDirectory(prefix="sfera-cleanup-test.", dir="/tmp") as root:
            harness = Harness(root, "/fixture/not-executed")

            def interrupt(*args, **kwargs):
                harness.on_signal(signal.SIGINT, None)
                return child

            with (patch("cases.subprocess.Popen", side_effect=interrupt),
                  patch("cases.os.getpgid", return_value=child.pid),
                  patch("cases.os.killpg") as terminate):
                with self.assertRaises(SystemExit) as exit_error:
                    harness.spawn("fixture", ["never-executed"], {})
                self.assertEqual(exit_error.exception.code, 128 + signal.SIGINT)
                terminate.assert_called_once_with(child.pid, signal.SIGTERM)
                child.wait.assert_called_once()
