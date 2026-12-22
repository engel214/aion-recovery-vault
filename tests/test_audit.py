"""Audit regressions: isolated synthetic directories only."""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import aion_vault as vault


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "a").write_bytes(b"one")
        (self.source / "b").write_bytes(b"two")
        self.cp = self.root / "checkpoint"
        self.dest = self.root / "recovered"

    def snapshot(self, **kwargs):
        return vault.snapshot(self.source, ["a", "b"], self.cp, **kwargs)

    def test_v1_same_manifest_bytes(self):
        info = self.snapshot()
        expected = vault.canonical({"schema": "aion-checkpoint/1", "files": [
            {"path": "a", "size": 3, "sha256": vault.digest(b"one")},
            {"path": "b", "size": 3, "sha256": vault.digest(b"two")}]})
        self.assertEqual((self.cp / "manifest.json").read_bytes(), expected)
        self.assertEqual(info["manifest_sha256"], vault.digest(expected))

    def test_strict_anchor_requirement(self):
        self.snapshot()
        for fn, args in ((vault.verify, (self.cp,)), (vault.restore, (self.cp, self.dest))):
            with self.subTest(fn=fn), self.assertRaisesRegex(vault.RecoveryError, "trusted-manifest-digest-required"):
                fn(*args, require_trusted_anchor=True)
        self.assertFalse(self.dest.exists())

    def test_anchor_scope_explicit_and_cli_requires_digest(self):
        trust = self.snapshot()["manifest_sha256"]
        self.assertEqual(vault.verify(self.cp)["integrity_scope"], "internal-consistency-only")
        info = vault.verify(self.cp, expected_manifest_sha256=trust, require_trusted_anchor=True)
        self.assertEqual(info["integrity_scope"], "trusted-manifest-digest-matched")
        command = [sys.executable, "-m", "aion_vault", "verify", "--checkpoint", str(self.cp),
                   "--require-trusted-anchor"]
        p = subprocess.run(command, capture_output=True)
        self.assertEqual(p.returncode, 2)
        self.assertEqual(json.loads(p.stderr)["reason"], "trusted-manifest-digest-required")
        p = subprocess.run(command + ["--expect-manifest-sha256", trust], capture_output=True)
        self.assertEqual(p.returncode, 0)
        self.assertTrue(json.loads(p.stdout)["trusted_digest_checked"])

    def test_destination_overlap_snapshot(self):
        nested = self.source / "nested"
        nested.mkdir()
        for path in (self.source / "output", nested / "output"):
            with self.subTest(path=path), self.assertRaisesRegex(vault.RecoveryError, "destination-overlaps-input"):
                vault.snapshot(self.source, ["a"], path)
            self.assertFalse(path.exists())

    def test_destination_overlap_restore_and_parent_alias(self):
        self.snapshot()
        alias = self.root / "alias"
        alias.symlink_to(self.cp, target_is_directory=True)
        for path in (self.cp / "output", alias / "output"):
            with self.subTest(path=path), self.assertRaisesRegex(vault.RecoveryError, "destination-overlaps-input"):
                vault.restore(self.cp, path)
            self.assertFalse(path.exists())
        self.assertEqual(vault.verify(self.cp)["status"], "verified")

    def test_partial_destination_never_reused(self):
        self.snapshot()
        actual = vault._write_new_fd
        def fault(root, name, data, **kwargs):
            if name == "b":
                raise vault.RecoveryError("injected-write-failure")
            return actual(root, name, data, **kwargs)
        with patch.object(vault, "_write_new_fd", side_effect=fault):
            with self.assertRaisesRegex(vault.RecoveryError, "injected-write-failure"):
                vault.restore(self.cp, self.dest)
        self.assertEqual((self.dest / "a").read_bytes(), b"one")
        self.assertFalse((self.dest / "b").exists())
        self.assertFalse((self.dest / vault.COMPLETE).exists())
        with self.assertRaises(vault.RecoveryError):
            vault.restore(self.cp, self.dest)
        self.assertEqual((self.source / "b").read_bytes(), b"two")

    def _fault_indicator_sync(self, indicator):
        real = os.fsync
        injected = []
        def fault(fd):
            if not injected and indicator.exists() and stat.S_ISDIR(os.fstat(fd).st_mode):
                injected.append(True)
                raise OSError("simulated final directory sync failure")
            return real(fd)
        return injected, fault

    def test_snapshot_manifest_sync_failure_removes_own_manifest(self):
        marker = self.cp / "manifest.json"
        injected, fault = self._fault_indicator_sync(marker)
        with patch.object(vault.os, "fsync", side_effect=fault):
            with self.assertRaisesRegex(vault.RecoveryError, "destination-write-failed-incomplete"):
                self.snapshot()
        self.assertEqual(injected, [True])
        self.assertFalse(marker.exists())
        self.assertTrue((self.cp / "blobs").is_dir())
        with self.assertRaises(vault.RecoveryError):
            vault.verify(self.cp)

    def test_restore_marker_sync_failure_removes_own_marker(self):
        self.snapshot()
        marker = self.dest / vault.COMPLETE
        injected, fault = self._fault_indicator_sync(marker)
        with patch.object(vault.os, "fsync", side_effect=fault):
            with self.assertRaisesRegex(vault.RecoveryError, "destination-write-failed-incomplete"):
                vault.restore(self.cp, self.dest)
        self.assertEqual(injected, [True])
        self.assertFalse(marker.exists())
        self.assertEqual((self.dest / "a").read_bytes(), b"one")
        self.assertEqual((self.dest / "b").read_bytes(), b"two")

    def test_fsync_on_new_nested_parent_and_root(self):
        (self.source / "sub").mkdir()
        (self.source / "sub" / "c").write_bytes(b"three")
        real = os.fsync
        directories = set()
        def record(fd):
            info = os.fstat(fd)
            if stat.S_ISDIR(info.st_mode):
                directories.add((info.st_dev, info.st_ino))
            return real(fd)
        with patch.object(vault.os, "fsync", side_effect=record):
            info = vault.snapshot(self.source, ["a", "sub/c"], self.cp)
            vault.restore(self.cp, self.dest, expected_manifest_sha256=info["manifest_sha256"])
        for path in (self.root, self.cp, self.cp / "blobs", self.dest, self.dest / "sub"):
            st = path.stat()
            self.assertIn((st.st_dev, st.st_ino), directories)

    def test_source_root_descriptor_pinned_during_reads(self):
        prior = self.root / "prior"
        actual = vault._read_relative_fd
        seen = []
        def read(fd, name, limit=vault.MAX_FILE, **kwargs):
            result = actual(fd, name, limit, **kwargs)
            if not seen:
                self.source.rename(prior)
                self.source.mkdir()
                (self.source / "b").write_bytes(b"new root")
            seen.append(name)
            return result
        with patch.object(vault, "_read_relative_fd", side_effect=read):
            info = self.snapshot()
        vault.restore(self.cp, self.dest, expected_manifest_sha256=info["manifest_sha256"])
        self.assertEqual((self.dest / "b").read_bytes(), b"two")
        self.assertEqual((self.source / "b").read_bytes(), b"new root")

    def test_checkpoint_root_descriptor_pinned_during_verification(self):
        self.snapshot()
        prior = self.root / "prior"
        actual = vault._read_relative_fd
        def read(fd, name, limit=vault.MAX_FILE, **kwargs):
            value = actual(fd, name, limit, **kwargs)
            if name == "manifest.json":
                self.cp.rename(prior)
                self.cp.mkdir()
            return value
        with patch.object(vault, "_read_relative_fd", side_effect=read):
            self.assertEqual(vault.verify(self.cp)["status"], "verified")
        self.assertEqual(list(self.cp.iterdir()), [])
        self.assertTrue((prior / "manifest.json").exists())

    def test_replaced_output_refuses_no_marker(self):
        self.snapshot()
        original = self.root / "original"
        actual = vault._write_new_fd
        seen = []
        def write(fd, name, data, **kwargs):
            actual(fd, name, data, **kwargs)
            if not seen:
                self.dest.rename(original)
                self.dest.mkdir()
                (self.dest / "sentinel").write_bytes(b"keep")
            seen.append(name)
        with patch.object(vault, "_write_new_fd", side_effect=write):
            with self.assertRaisesRegex(vault.RecoveryError, "destination-replaced-incomplete"):
                vault.restore(self.cp, self.dest)
        self.assertEqual([x.name for x in self.dest.iterdir()], ["sentinel"])
        self.assertEqual((self.dest / "sentinel").read_bytes(), b"keep")
        self.assertFalse((original / vault.COMPLETE).exists())
        self.assertEqual((original / "b").read_bytes(), b"two")

    def test_replacement_after_marker_sync_removes_only_own_marker(self):
        self.snapshot()
        original = self.root / "original"
        actual = vault._require_destination_identity
        calls = []
        def check(root, parent, name):
            calls.append(name)
            if len(calls) == 2:
                self.dest.rename(original)
                self.dest.mkdir()
                (self.dest / vault.COMPLETE).write_bytes(b"unrelated-marker")
            return actual(root, parent, name)
        with patch.object(vault, "_require_destination_identity", side_effect=check):
            with self.assertRaisesRegex(vault.RecoveryError, "destination-replaced-incomplete"):
                vault.restore(self.cp, self.dest)
        self.assertEqual(len(calls), 2)
        self.assertFalse((original / vault.COMPLETE).exists())
        self.assertEqual((self.dest / vault.COMPLETE).read_bytes(), b"unrelated-marker")
        self.assertEqual((original / "a").read_bytes(), b"one")

    def test_v1_owner_executable_is_not_available_even_with_anchor(self):
        (self.source / "a").chmod(0o700)
        trust = self.snapshot()["manifest_sha256"]
        with self.assertRaisesRegex(vault.RecoveryError, "executable-metadata-unavailable"):
            vault.restore(self.cp, self.dest, expected_manifest_sha256=trust, restore_executable=True)
        self.assertFalse(self.dest.exists())

    def test_v2_modes_opt_in_anchor_and_only_owner_exec(self):
        (self.source / "a").chmod(0o751)
        (self.source / "b").chmod(0o641)
        trust = self.snapshot(record_executable=True)["manifest_sha256"]
        rows = json.loads((self.cp / "manifest.json").read_bytes())["files"]
        self.assertEqual([r["owner_executable"] for r in rows], [True, False])
        with self.assertRaisesRegex(vault.RecoveryError, "trusted-manifest-digest-required"):
            vault.restore(self.cp, self.dest, restore_executable=True)
        self.assertFalse(self.dest.exists())
        with self.assertRaisesRegex(vault.RecoveryError, "manifest-digest-mismatch"):
            vault.restore(self.cp, self.dest, expected_manifest_sha256="0" * 64, restore_executable=True)
        self.assertFalse(self.dest.exists())
        baseline = self.root / "bytes-only"
        vault.restore(self.cp, baseline, expected_manifest_sha256=trust)
        self.assertEqual(stat.S_IMODE((baseline / "a").stat().st_mode) & 0o111, 0)
        info = vault.restore(self.cp, self.dest, expected_manifest_sha256=trust, restore_executable=True)
        self.assertTrue(info["executable_metadata_applied"])
        self.assertEqual(stat.S_IMODE((self.dest / "a").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.dest / "b").stat().st_mode) & 0o177, 0)
        self.assertEqual((self.dest / vault.COMPLETE).read_text(), trust + "\n")

    def test_v2_invalid_owner_executable_metadata(self):
        manifest = {"schema": vault.MODE_SCHEMA, "files": [
            {"path": "a", "size": 0, "sha256": vault.digest(b""), "owner_executable": 1}]}
        with self.assertRaisesRegex(vault.RecoveryError, "invalid-executable-flag"):
            vault.parse_manifest(vault.canonical(manifest))

    def test_v2_cli_explicit_owner_exec(self):
        (self.source / "a").chmod(0o700)
        command = [sys.executable, "-m", "aion_vault"]
        result = subprocess.run(command + ["snapshot", "--source", str(self.source), "--file", "a",
            "--destination", str(self.cp), "--record-executable"], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        trust = json.loads(result.stdout)["manifest_sha256"]
        base = command + ["restore", "--checkpoint", str(self.cp), "--destination", str(self.dest),
                          "--restore-executable"]
        refused = subprocess.run(base, capture_output=True)
        self.assertEqual(refused.returncode, 2)
        result = subprocess.run(base + ["--expect-manifest-sha256", trust], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE((self.dest / "a").stat().st_mode), 0o700)
