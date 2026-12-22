import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from aion_vault import RecoveryError, snapshot, verify, restore

class ManifestAnchorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.source=self.root/"input"
        self.source.mkdir()
        (self.source/"a").write_bytes(b"first")
        self.cp=self.root/"cp"
        self.dest=self.root/"recovered"
        self.trusted=snapshot(self.source,["a"],self.cp)["manifest_sha256"]

    def tearDown(self):
        self.temp.cleanup()

    def test_expected_digest_verified(self):
        r=verify(self.cp,expected_manifest_sha256=self.trusted)
        self.assertTrue(r["trusted_digest_checked"])
        self.assertTrue(restore(self.cp,self.dest,expected_manifest_sha256=self.trusted)["trusted_digest_checked"])

    def test_mismatch_before_destination_exists(self):
        with self.assertRaisesRegex(RecoveryError,"manifest-digest-mismatch"):
            restore(self.cp,self.dest,expected_manifest_sha256="0"*64)
        self.assertFalse(self.dest.exists())

    def test_internal_coherence_alone_not_external_trust(self):
        (self.source/"a").write_bytes(b"second")
        other=self.root/"other"
        second=snapshot(self.source,["a"],other)
        self.assertEqual(verify(other)["status"],"verified")
        self.assertFalse(verify(other)["trusted_digest_checked"])
        self.assertNotEqual(second["manifest_sha256"],self.trusted)
        with self.assertRaisesRegex(RecoveryError,"manifest-digest-mismatch"):
            restore(other,self.dest,expected_manifest_sha256=self.trusted)
        self.assertFalse(self.dest.exists())

    def test_exact_bytes_not_semantic_json(self):
        path=self.cp/"manifest.json"
        path.write_text(json.dumps(json.loads(path.read_text()),indent=2))
        self.assertEqual(verify(self.cp)["status"],"verified")
        with self.assertRaisesRegex(RecoveryError,"manifest-digest-mismatch"):
            verify(self.cp,expected_manifest_sha256=self.trusted)

    def test_invalid_expected_digest(self):
        for bad in ("bad",True,"A"*64):
            with self.subTest(bad=bad),self.assertRaisesRegex(RecoveryError,"invalid-expected-manifest-digest"):
                verify(self.cp,expected_manifest_sha256=bad)

    def test_cli_refuses_wrong_trusted_manifest(self):
        command=[sys.executable,"-m","aion_vault","restore","--checkpoint",str(self.cp),
                 "--destination",str(self.dest),"--expect-manifest-sha256","0"*64]
        p=subprocess.run(command,capture_output=True)
        self.assertEqual(p.returncode,2)
        self.assertFalse(self.dest.exists())
        command[-1]=self.trusted
        p=subprocess.run(command,capture_output=True)
        self.assertEqual(p.returncode,0)
        self.assertTrue(json.loads(p.stdout)["trusted_digest_checked"])
