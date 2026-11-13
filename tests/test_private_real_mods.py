"""Regression checks for screenshot evidence and isolated-process cleanup."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from private_real_mods import stop_process, temporary_workspace, validate_screenshots


class PrivateRealModsHarnessTests(unittest.TestCase):
    def screenshot_files(self, folder):
        names = [f"publish-{index}" for index in range(6)]
        names += ["install-before-0", "install-before-1", "install-after"]
        names += [phase + suffix for phase in ("collection_local", "collection_catalog") for suffix in ("-before-0", "-after")]
        names += ["collection-publish-0-choice", "mod-second-repository-choice"]
        names += [f"collection-publish-{i}-{stage}" for i in range(3) for stage in ("form", "after")]
        names += ["mod-second-repository-form", "mod-second-repository-after", "collection_published-before-0", "collection_published-after"]
        for name in names:
            (folder / (name + ".png")).write_bytes(name.encode())

    def test_distinct_capture_hashes_are_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            self.screenshot_files(folder)
            result = validate_screenshots(folder)
            self.assertEqual(result["count"], 25)
            self.assertEqual(len({entry["sha256"] for entry in result["files"]}), 25)
            self.assertTrue(result["pairwise_distinct"])

    def test_duplicate_across_different_phases_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            self.screenshot_files(folder)
            (folder / "collection_catalog-after.png").write_bytes((folder / "publish-0.png").read_bytes())
            with self.assertRaisesRegex(AssertionError, "identical GUI screenshots"):
                validate_screenshots(folder)

    def test_missing_capture_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            self.screenshot_files(folder)
            (folder / "install-after.png").unlink()
            with self.assertRaisesRegex(AssertionError, "GUI screenshot missing"):
                validate_screenshots(folder)

    def rmtree_after_lock(self, path):
        self.remove_attempts += 1
        if self.remove_attempts < 3:
            error = PermissionError("delayed Windows file-handle release")
            error.winerror = 32
            raise error
        self.real_rmtree(path)

    def test_delayed_sharing_violation_retries_then_removes_workspace(self):
        import shutil
        self.real_rmtree = shutil.rmtree
        self.remove_attempts = 0
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with patch("private_real_mods.shutil.rmtree", side_effect=self.rmtree_after_lock), patch("private_real_mods.time.sleep"):
                with temporary_workspace(output) as workspace:
                    (Path(workspace) / "keys.db").write_bytes(b"temporary database fixture")
            self.assertFalse(Path(workspace).exists())
            result = json.loads((output / "cleanup.json").read_text())
            self.assertEqual(result, {"status": "passed", "attempts": 3, "workspace_removed": True})

    @unittest.skipIf(os.name == "nt", "Windows TerminateProcess cannot be ignored like SIGTERM")
    def test_unresponsive_child_is_killed_and_reaped(self):
        child = subprocess.Popen([sys.executable, "-c", "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); print('ready',flush=True); time.sleep(30)"],
                                 stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(child.stdout.readline().strip(), "ready")
            result = stop_process(child, timeout=.2)
            self.assertTrue(result["killed"])
            self.assertTrue(result["exited"])
            self.assertIsNotNone(child.poll())
            self.assertEqual(result["returncode"], child.returncode)
        finally:
            stop_process(child, timeout=1)
            child.stdout.close()


if __name__ == "__main__":
    unittest.main()
