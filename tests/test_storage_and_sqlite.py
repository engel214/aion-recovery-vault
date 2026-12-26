"""Synthetic storage faults and application-consistent SQLite export validation.

Never targets real files or modifies the kernel/storage stack. Standard library.
"""
import errno
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest
from unittest.mock import patch

import aion_vault as vault


def tree(root):
    return {p.relative_to(root).as_posix(): p.read_bytes()
            for p in root.rglob("*") if p.is_file()}


class StorageFailureTests(unittest.TestCase):
    def test_storage_errors_preserve_inputs_and_require_fresh_retry(self):
        # Simulate errors at file write, flush, and real file/directory sync
        # boundaries, not at the top-level snapshot/restore function.
        cases = ("payload-enospc", "payload-eio", "payload-short",
                 "payload-flush", "payload-fsync", "marker-enospc",
                 "marker-fsync", "marker-parent-fsync")
        for operation in ("snapshot", "restore"):
            for case in cases:
                with self.subTest(operation=operation, case=case), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    source = root / "source"
                    source.mkdir()
                    (source / "root.txt").write_bytes(b"one")
                    (source / "nested").mkdir()
                    (source / "nested" / "second.bin").write_bytes(bytes(range(64)))
                    names = ["root.txt", "nested/second.bin"]
                    original = tree(source)
                    trusted = root / "trusted"
                    anchor = vault.snapshot(source, names, trusted)["manifest_sha256"]
                    trusted_before = tree(trusted)
                    dest = root / "failed"
                    indicator = dest / ("manifest.json" if operation == "snapshot" else vault.COMPLETE)
                    anchor_args = dict(expected_manifest_sha256=anchor, require_trusted_anchor=True)
                    injected = []
                    real_fdopen = os.fdopen
                    real_fsync = os.fsync

                    def fail(code):
                        injected.append(case)
                        raise OSError(code, "synthetic storage fault")

                    def phase():
                        return "marker" if indicator.exists() else "payload"

                    class Handle:
                        def __init__(self, handle):
                            self.handle = handle
                        def __enter__(self):
                            self.handle.__enter__()
                            return self
                        def __exit__(self, *args):
                            return self.handle.__exit__(*args)
                        def fileno(self):
                            return self.handle.fileno()
                        def write(self, data):
                            if not injected and case == phase() + "-enospc":
                                self.handle.write(data[:1])
                                fail(errno.ENOSPC)
                            if not injected and case == phase() + "-eio":
                                fail(errno.EIO)
                            if not injected and case == phase() + "-short":
                                injected.append(case)
                                return self.handle.write(data[:1])
                            return self.handle.write(data)
                        def flush(self):
                            if not injected and case == phase() + "-flush":
                                fail(errno.ENOSPC)
                            return self.handle.flush()

                    def fdopen(fd, mode, *args, **kwargs):
                        handle = real_fdopen(fd, mode, *args, **kwargs)
                        return Handle(handle) if mode == "wb" else handle

                    def fsync(fd):
                        regular = stat.S_ISREG(os.fstat(fd).st_mode)
                        label = phase() + ("-fsync" if regular else "-parent-fsync")
                        if not injected and case == label:
                            fail(errno.EIO)
                        return real_fsync(fd)

                    def run(path):
                        return (vault.snapshot(source, names, path) if operation == "snapshot"
                                else vault.restore(trusted, path, **anchor_args))

                    with patch.object(vault.os, "fdopen", side_effect=fdopen), patch.object(vault.os, "fsync", side_effect=fsync):
                        with self.assertRaisesRegex(vault.RecoveryError, "^destination-write-failed-incomplete$"):
                            run(dest)
                    self.assertEqual(injected, [case])
                    self.assertTrue(dest.is_dir())
                    self.assertFalse(indicator.exists())
                    partial = tree(dest)
                    with self.assertRaisesRegex(vault.RecoveryError, "^destination-not-new-or-unavailable$"):
                        run(dest)
                    self.assertEqual(tree(dest), partial)
                    if operation == "snapshot":
                        bad_restore = root / "bad-restore"
                        with self.assertRaises(vault.RecoveryError):
                            vault.restore(dest, bad_restore, **anchor_args)
                        self.assertFalse(bad_restore.exists())
                    fresh = root / "fresh"
                    outcome = run(fresh)
                    self.assertEqual(outcome["manifest_sha256"], anchor)
                    if operation == "snapshot":
                        self.assertEqual(tree(fresh), trusted_before)
                        recovered = root / "recovered"
                        vault.restore(fresh, recovered, **anchor_args)
                    else:
                        recovered = fresh
                    self.assertEqual(tree(recovered), {**original, vault.COMPLETE: (anchor + "\n").encode("ascii")})
                    self.assertEqual(tree(source), original)
                    self.assertEqual(tree(trusted), trusted_before)
                    self.assertEqual(vault.verify(trusted, **anchor_args)["status"], "verified")


class SQLiteConsistencyTests(unittest.TestCase):
    def test_sqlite_online_backup_and_raw_live_db_counterexample(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            live = root / "live"
            live.mkdir()
            db = live / "ledger.db"
            export = root / "export"
            export.mkdir()
            api_export = export / "consistent.db"
            writer = sqlite3.connect(db)
            reader = sqlite3.connect(db)
            backup = sqlite3.connect(api_export)
            try:
                self.assertEqual(writer.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
                writer.execute("PRAGMA wal_autocheckpoint=0")
                writer.executescript("""
                    CREATE TABLE ledger (id INTEGER PRIMARY KEY, debit INT, credit INT,
                                         CHECK(debit=credit));
                    INSERT INTO ledger VALUES (1,100,100);
                """)
                writer.commit()
                self.assertEqual(writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0], 0)
                writer.execute("INSERT INTO ledger VALUES (2,25,25)")
                writer.commit()
                self.assertGreater((live / "ledger.db-wal").stat().st_size, 0)
                writer.execute("BEGIN IMMEDIATE")
                writer.execute("INSERT INTO ledger VALUES (3,7,7)") # not committed
                # Backup using a separate reader while writer has an active transaction.
                reader.backup(backup, pages=16)
                self.assertEqual(backup.execute("PRAGMA integrity_check").fetchone(), ("ok",))
                self.assertEqual(backup.execute("SELECT id,debit,credit FROM ledger ORDER BY id").fetchall(),
                                 [(1,100,100),(2,25,25)])
                backup.close()
                expected = api_export.read_bytes()
                anchor = vault.snapshot(export, ["consistent.db"], root / "trusted")["manifest_sha256"]
                result = vault.restore(root / "trusted", root / "restored",
                                       expected_manifest_sha256=anchor, require_trusted_anchor=True)
                restored = root / "restored" / "consistent.db"
                self.assertTrue(result["trusted_digest_checked"])
                self.assertEqual(restored.read_bytes(), expected)
                with closing(sqlite3.connect(restored.as_uri() + "?mode=ro", uri=True)) as recovered:
                    self.assertEqual(recovered.execute("PRAGMA integrity_check").fetchone(), ("ok",))
                    self.assertEqual(recovered.execute("SELECT COUNT(*),SUM(debit),SUM(credit) FROM ledger").fetchone(),
                                     (2,125,125))
                    self.assertEqual(recovered.execute("SELECT id FROM ledger ORDER BY id").fetchall(), [(1,), (2,)])
                # Deliberately capture only raw main DB file, excluding live WAL.
                # This can verify perfectly as bytes while losing committed rows.
                raw_expected = db.read_bytes()
                raw_anchor = vault.snapshot(live, ["ledger.db"], root / "raw-checkpoint")["manifest_sha256"]
                vault.restore(root / "raw-checkpoint", root / "raw-restored",
                              expected_manifest_sha256=raw_anchor, require_trusted_anchor=True)
                raw_restored = root / "raw-restored" / "ledger.db"
                self.assertEqual(raw_restored.read_bytes(), raw_expected)
                with closing(sqlite3.connect(raw_restored.as_uri() + "?mode=ro", uri=True)) as raw:
                    self.assertEqual(raw.execute("PRAGMA integrity_check").fetchone(), ("ok",))
                    self.assertEqual(raw.execute("SELECT id FROM ledger ORDER BY id").fetchall(), [(1,)])
                self.assertEqual(writer.execute("SELECT id FROM ledger ORDER BY id").fetchall(), [(1,), (2,), (3,)])
                writer.rollback()
                self.assertEqual(writer.execute("SELECT id FROM ledger ORDER BY id").fetchall(), [(1,), (2,)])

                # A later committed change must not follow a completed checkpoint.
                writer.execute("INSERT INTO ledger VALUES (4,9,9)")
                writer.commit()
                self.assertEqual(writer.execute("SELECT COUNT(*) FROM ledger").fetchone(), (3,))
                vault.restore(root / "trusted", root / "later",
                              expected_manifest_sha256=anchor, require_trusted_anchor=True)
                later = root / "later" / "consistent.db"
                self.assertEqual(later.read_bytes(), expected)
                with closing(sqlite3.connect(later.as_uri() + "?mode=ro", uri=True)) as frozen:
                    self.assertEqual(frozen.execute("SELECT id FROM ledger ORDER BY id").fetchall(),
                                     [(1,), (2,)])
            finally:
                backup.close()
                reader.close()
                writer.close()


if __name__ == "__main__":
    unittest.main()
