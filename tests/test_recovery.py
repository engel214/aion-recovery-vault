import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from aion_vault import RecoveryError, snapshot, verify, restore, parse_manifest, canonical, names_valid

class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.source=self.root/"source"
        self.source.mkdir()
        (self.source/"sub").mkdir()
        (self.source/"a.txt").write_bytes(b"known demo bytes")
        (self.source/"sub/b.txt").write_bytes(b"known demo bytes")
        self.checkpoint=self.root/"checkpoint"
        self.destination=self.root/"recovered"

    def tearDown(self):
        self.temp.cleanup()

    def make(self):
        return snapshot(self.source,["a.txt","sub/b.txt"],self.checkpoint)

    def test_create_verify_restore_and_dedup(self):
        r=self.make()
        self.assertEqual(r["files"],2)
        self.assertEqual(r["unique_blobs"],1)
        self.assertEqual(verify(self.checkpoint)["status"],"verified")
        self.assertEqual(restore(self.checkpoint,self.destination)["status"],"restored-to-new-directory")
        self.assertEqual((self.destination/"a.txt").read_bytes(),(self.source/"a.txt").read_bytes())
        self.assertEqual((self.destination/"sub/b.txt").read_bytes(),(self.source/"sub/b.txt").read_bytes())
        self.assertTrue((self.destination/".aion-restore-complete").is_file())

    def test_restores_original_after_source_changes(self):
        self.make()
        (self.source/"a.txt").write_text("changed")
        restore(self.checkpoint,self.destination)
        self.assertEqual((self.destination/"a.txt").read_bytes(),b"known demo bytes")
        self.assertEqual((self.source/"a.txt").read_text(),"changed")

    def test_not_overwriting_checkpoint(self):
        self.make()
        with self.assertRaises(RecoveryError):
            self.make()

    def test_not_overwriting_existing_destination_even_empty(self):
        self.make()
        self.destination.mkdir()
        with self.assertRaises(RecoveryError):
            restore(self.checkpoint,self.destination)
        self.assertEqual(list(self.destination.iterdir()),[])

    def test_tampered_blob_refuses_before_writing(self):
        self.make()
        next((self.checkpoint/"blobs").iterdir()).write_bytes(b"bad")
        with self.assertRaises(RecoveryError):
            restore(self.checkpoint,self.destination)
        self.assertFalse(self.destination.exists())

    def test_same_size_corruption_refused(self):
        self.make()
        p=next((self.checkpoint/"blobs").iterdir())
        p.write_bytes(b"x"*p.stat().st_size)
        with self.assertRaises(RecoveryError):
            verify(self.checkpoint)

    def test_missing_manifest_refused(self):
        self.make()
        (self.checkpoint/"manifest.json").rename(self.checkpoint/"incomplete")
        with self.assertRaises(RecoveryError):
            restore(self.checkpoint,self.destination)
        self.assertFalse(self.destination.exists())

    def test_missing_blob_refused(self):
        self.make()
        p=next((self.checkpoint/"blobs").iterdir())
        p.rename(self.root/"missing")
        with self.assertRaises(RecoveryError):
            verify(self.checkpoint)

    def test_invalid_paths(self):
        for n in ("../x","/tmp/x","a//b","a/../b","a\\b",".aion-restore-complete",".AION-RESTORE-COMPLETE","a."):
            with self.subTest(n=n),self.assertRaises(RecoveryError):
                snapshot(self.source,[n],self.checkpoint)
        self.assertFalse(self.checkpoint.exists())

    def test_duplicate_and_conflicting_names(self):
        for names in (["a","a"],["A","a"],["a","a/b"],["a/b","A/c"]):
            with self.subTest(names=names),self.assertRaises(RecoveryError):
                names_valid(names)

    def test_symlink_and_directory_refused(self):
        (self.source/"link").symlink_to(self.source/"a.txt")
        (self.source/"sub-link").symlink_to(self.source/"sub",target_is_directory=True)
        for n in ("link","sub-link/b.txt","sub"):
            with self.subTest(n=n),self.assertRaises(RecoveryError):
                snapshot(self.source,[n],self.checkpoint)

    def test_hardlink_and_fifo_refused(self):
        os.link(self.source/"a.txt",self.source/"hard")
        os.mkfifo(self.source/"fifo")
        for n in ("hard","fifo"):
            with self.subTest(n=n),self.assertRaises(RecoveryError):
                snapshot(self.source,[n],self.checkpoint)

    def test_blob_symlink_refused(self):
        self.make()
        p=next((self.checkpoint/"blobs").iterdir())
        p.rename(self.root/"copy")
        p.symlink_to(self.root/"copy")
        with self.assertRaises(RecoveryError):
            verify(self.checkpoint)

    def test_source_privacy(self):
        r=self.make()
        text=json.dumps(r)
        self.assertNotIn("a.txt",text)
        self.assertNotIn("known demo bytes",text)
        self.assertNotIn(str(self.root),text)

    def test_invalid_manifest_duplicate_key(self):
        with self.assertRaises(RecoveryError):
            parse_manifest(b'{"schema":"aion-checkpoint/1","schema":"x","files":[]}')

    def test_invalid_manifest_bool_size(self):
        m={"schema":"aion-checkpoint/1","files":[{"path":"a","size":True,"sha256":"0"*64}]}
        with self.assertRaises(RecoveryError):
            parse_manifest(canonical(m))

    def test_invalid_manifest_path(self):
        m={"schema":"aion-checkpoint/1","files":[{"path":"../out","size":0,"sha256":"0"*64}]}
        with self.assertRaises(RecoveryError):
            parse_manifest(canonical(m))

    def test_total_limit(self):
        with patch("aion_vault.MAX_TOTAL", 20):
            with self.assertRaises(RecoveryError):
                self.make()
        self.assertFalse(self.checkpoint.exists())

    def test_new_directories_and_files_private(self):
        self.make()
        restore(self.checkpoint,self.destination)
        self.assertEqual(self.checkpoint.stat().st_mode & 0o077,0)
        self.assertEqual((self.checkpoint/"manifest.json").stat().st_mode & 0o077,0)
        self.assertEqual(self.destination.stat().st_mode & 0o077,0)
        self.assertEqual((self.destination/"sub/b.txt").stat().st_mode & 0o077,0)

    def test_cli(self):
        command=[sys.executable,"-m","aion_vault"]
        r=subprocess.run(command+["snapshot","--source",str(self.source),"--file","a.txt","--destination",str(self.checkpoint)],capture_output=True)
        self.assertEqual(r.returncode,0)
        r=subprocess.run(command+["verify","--checkpoint",str(self.checkpoint)],capture_output=True)
        self.assertEqual(r.returncode,0)
        r=subprocess.run(command+["restore","--checkpoint",str(self.checkpoint),"--destination",str(self.destination)],capture_output=True)
        self.assertEqual(r.returncode,0)
        r=subprocess.run(command+["restore","--checkpoint",str(self.checkpoint),"--destination",str(self.destination)],capture_output=True)
        self.assertEqual(r.returncode,2)
