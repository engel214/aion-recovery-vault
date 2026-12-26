"""Real SIGKILL interruption tests. POSIX, synthetic files, no production paths.

Run: python3 -B -m unittest discover -s tests -p test_process_interruption.py -v
The child invokes the public CLI while instrumenting named write boundaries.
"""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

import aion_vault as vault
from aion_vault.__main__ import main

NAMES = ("one.txt", "nested/two.bin", "nested/three.txt")
CONTENTS = (b"synthetic-one\n", bytes(range(256)) * 8, b"synthetic-one\n")
PHASES = ("before-first-file", "after-first-file", "before-indicator",
          "after-indicator-create", "after-indicator-sync")
ROOT = Path(__file__).resolve().parents[1]


def interrupted_child(phase, args):
    """Only kill the current, explicitly launched test child."""
    def stop():
        os.write(2, ("injected-SIGKILL:" + phase + "\n").encode("ascii"))
        os.kill(os.getpid(), signal.SIGKILL)

    original_write = vault._write_new_fd
    original_commit = vault._commit_indicator
    original_open = os.open
    file_count = 0

    def write(*a, **kw):
        nonlocal file_count
        if file_count == 0 and phase == "before-first-file":
            stop()
        result = original_write(*a, **kw)
        file_count += 1
        if file_count == 1 and phase == "after-first-file":
            stop()
        return result

    def commit(root, parent, name, indicator, data):
        if phase == "before-indicator":
            stop()
        if phase == "after-indicator-create":
            def opened(path, flags, *a, **kw):
                fd = original_open(path, flags, *a, **kw)
                if path == indicator and flags & os.O_EXCL:
                    # File now exists, but not one byte has been written.
                    stop()
                return fd
            os.open = opened
            try:
                return original_commit(root, parent, name, indicator, data)
            finally:
                os.open = original_open
        result = original_commit(root, parent, name, indicator, data)
        if phase == "after-indicator-sync":
            # Real sync completed, but success has not been returned/printed.
            stop()
        return result

    vault._write_new_fd = write
    vault._commit_indicator = commit
    return main(args)


@unittest.skipUnless(os.name == "posix" and hasattr(signal, "SIGKILL"),
                     "requires POSIX SIGKILL")
class AbruptInterruptionTests(unittest.TestCase):
    def cli(self, *args, phase=None):
        command = [sys.executable, "-B"]
        if phase is None:
            command += ["-m", "aion_vault"]
        else:
            command += [str(Path(__file__).resolve()), "--interrupt", phase]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT)
        outcome = subprocess.run(command + list(args), cwd=ROOT, env=env,
                                 capture_output=True, timeout=15)
        if phase is not None:
            self.assertEqual(outcome.returncode, -signal.SIGKILL, outcome.stderr)
            self.assertEqual(outcome.stdout, b"")
            self.assertEqual(outcome.stderr, ("injected-SIGKILL:" + phase + "\n").encode())
        return outcome

    def good(self, *args):
        result = self.cli(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def fixture(self, parent):
        source = parent / "source"
        source.mkdir()
        for name, data in zip(NAMES, CONTENTS):
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        checkpoint = parent / "trusted-checkpoint"
        report = self.good(*self.snapshot_args(source, checkpoint))
        anchor = report["manifest_sha256"]
        self.assertEqual(self.good(*self.verify_args(checkpoint, anchor))["status"], "verified")
        return source, checkpoint, anchor

    def snapshot_args(self, source, destination):
        args = ["snapshot", "--source", str(source), "--destination", str(destination)]
        for name in NAMES:
            args += ["--file", name]
        return args

    def verify_args(self, checkpoint, anchor):
        return ["verify", "--checkpoint", str(checkpoint),
                "--require-trusted-anchor", "--expect-manifest-sha256", anchor]

    def restore_args(self, checkpoint, destination, anchor):
        return ["restore", "--checkpoint", str(checkpoint), "--destination", str(destination),
                "--require-trusted-anchor", "--expect-manifest-sha256", anchor]

    def tree(self, root):
        return {str(p.relative_to(root)): p.read_bytes()
                for p in root.rglob("*") if p.is_file()}

    def assert_originals(self, source, checkpoint, checkpoint_before):
        self.assertEqual(self.tree(source), dict(zip(NAMES, CONTENTS)))
        self.assertEqual(self.tree(checkpoint), checkpoint_before)

    def assert_refused_unchanged(self, command, destination):
        before = self.tree(destination)
        result = self.cli(*command)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(json.loads(result.stderr)["reason"],
                         "destination-not-new-or-unavailable")
        self.assertEqual(self.tree(destination), before)

    def assert_indicator(self, destination, marker, phase, expected):
        path = destination / marker
        if phase in ("before-first-file", "after-first-file", "before-indicator"):
            self.assertFalse(path.exists())
        elif phase == "after-indicator-create":
            self.assertEqual(path.read_bytes(), b"")
        else:
            self.assertEqual(path.read_bytes(), expected)

    def test_snapshot_process_kill_and_retry(self):
        for phase in PHASES:
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temp:
                parent = Path(temp)
                source, checkpoint, anchor = self.fixture(parent)
                checkpoint_before = self.tree(checkpoint)
                destination = parent / "interrupted-snapshot"
                cmd = self.snapshot_args(source, destination)
                self.cli(*cmd, phase=phase)
                self.assertTrue(destination.is_dir())
                self.assert_indicator(destination, "manifest.json", phase,
                                      checkpoint_before["manifest.json"])

                verify_result = self.cli(*self.verify_args(destination, anchor))
                restore_destination = parent / "interrupted-checkpoint-output"
                if phase != "after-indicator-sync":
                    self.assertEqual(verify_result.returncode, 2)
                    refused = self.cli(*self.restore_args(destination, restore_destination, anchor))
                    self.assertEqual(refused.returncode, 2)
                    self.assertFalse(restore_destination.exists())
                else:
                    # Data can be correct after a kill; successful operation status is absent.
                    self.assertEqual(verify_result.returncode, 0)
                    self.assertEqual(self.tree(destination), checkpoint_before)
                self.assert_refused_unchanged(cmd, destination)

                fresh = parent / "retry-snapshot"
                self.assertEqual(self.good(*self.snapshot_args(source, fresh))["manifest_sha256"],
                                 anchor)
                self.assertEqual(self.tree(fresh), checkpoint_before)
                fresh_restore = parent / "retry-restore"
                self.good(*self.restore_args(fresh, fresh_restore, anchor))
                self.assertEqual(self.tree(fresh_restore),
                                 {**dict(zip(NAMES, CONTENTS)),
                                  vault.COMPLETE: (anchor + "\n").encode("ascii")})
                self.assert_originals(source, checkpoint, checkpoint_before)

    def test_restore_process_kill_and_retry(self):
        for phase in PHASES:
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temp:
                parent = Path(temp)
                source, checkpoint, anchor = self.fixture(parent)
                checkpoint_before = self.tree(checkpoint)
                destination = parent / "interrupted-restore"
                cmd = self.restore_args(checkpoint, destination, anchor)
                self.cli(*cmd, phase=phase)
                self.assertTrue(destination.is_dir())
                marker = (anchor + "\n").encode("ascii")
                self.assert_indicator(destination, vault.COMPLETE, phase, marker)
                # Record every data write boundary, not merely marker presence.
                expected_count = {"before-first-file": 0, "after-first-file": 1,
                                  "before-indicator": 3, "after-indicator-create": 3,
                                  "after-indicator-sync": 3}[phase]
                files = self.tree(destination)
                files.pop(vault.COMPLETE, None)
                self.assertEqual(files, dict(zip(NAMES[:expected_count], CONTENTS[:expected_count])))
                self.assert_refused_unchanged(cmd, destination)

                fresh = parent / "retry-restore"
                self.good(*self.restore_args(checkpoint, fresh, anchor))
                self.assertEqual(self.tree(fresh), {**dict(zip(NAMES, CONTENTS)),
                                                   vault.COMPLETE: marker})
                self.assert_originals(source, checkpoint, checkpoint_before)


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--interrupt":
        # Child processes never target any data except paths supplied by the test.
        raise SystemExit(interrupted_child(sys.argv[2], sys.argv[3:]))
    unittest.main()
