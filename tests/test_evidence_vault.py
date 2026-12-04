"""Tests for the evidence vault (v1.7): sealing, hash chain,
tamper detection, 0600 permissions, and the tamper incident."""

import json
import os
import stat
import tempfile
import unittest

from aegis.evidence_vault import (
    GENESIS_SEAL, TAMPER_ALERT, load_manifest, raise_tamper_incident,
    seal_file, seal_vault, verify_vault,
)


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


class TestEvidenceVault(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.evidence = os.path.join(self.tmpdir, "evidence")
        os.makedirs(self.evidence)
        self.pack = os.path.join(self.evidence, "2026-12-04-pack.json")
        _write(self.pack, '{"title": "Fake MCP server", "score": 100}')

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_seal_verify_round_trip(self):
        entry, was_new = seal_file(self.pack, self.tmpdir)
        self.assertTrue(was_new)
        self.assertEqual(entry["previous_seal"], GENESIS_SEAL)
        result = verify_vault(self.tmpdir)
        self.assertTrue(result["ok"])
        self.assertTrue(result["chain_ok"])
        self.assertEqual(result["checked"], 1)
        self.assertEqual(result["tampered"], [])
        self.assertEqual(result["missing"], [])

    def test_tamper_detected_after_edit(self):
        seal_file(self.pack, self.tmpdir)
        with open(self.pack, "a", encoding="utf-8") as f:
            f.write("\nATTACKER EDIT\n")
        result = verify_vault(self.tmpdir)
        self.assertFalse(result["ok"])
        self.assertEqual(result["tampered"],
                         ["evidence/2026-12-04-pack.json"])
        self.assertTrue(result["chain_ok"])  # the file changed, not
        # the ledger - the chain itself is intact, the seal is not.

    def test_chain_break_detected(self):
        other = os.path.join(self.evidence, "2026-12-04-other.json")
        _write(other, '{"title": "Second pack"}')
        seal_file(self.pack, self.tmpdir)
        seal_file(other, self.tmpdir)
        # Attack the LEDGER: change the second entry's link to the
        # first. The file contents still match, but the chain is
        # broken - and the second entry's own seal no longer
        # matches its contents either.
        manifest = load_manifest(self.tmpdir)
        manifest["entries"][1]["previous_seal"] = "0" * 64
        with open(os.path.join(self.tmpdir, "vault-manifest.json"),
                  "w", encoding="utf-8") as f:
            json.dump(manifest, f)
        result = verify_vault(self.tmpdir)
        self.assertFalse(result["ok"])
        self.assertFalse(result["chain_ok"])

    def test_seal_sets_0600(self):
        seal_file(self.pack, self.tmpdir)
        mode = stat.S_IMODE(os.stat(self.pack).st_mode)
        self.assertEqual(mode, 0o600)

    def test_sealing_unchanged_file_is_idempotent(self):
        first, was_new = seal_file(self.pack, self.tmpdir)
        second, was_new_again = seal_file(self.pack, self.tmpdir)
        self.assertTrue(was_new)
        self.assertFalse(was_new_again)
        self.assertEqual(first["seal"], second["seal"])
        manifest = load_manifest(self.tmpdir)
        self.assertEqual(len(manifest["entries"]), 1)

    def test_changed_file_gets_new_ledger_entry(self):
        seal_file(self.pack, self.tmpdir)
        _write(self.pack, '{"title": "Fake MCP server", "score": 95}')
        entry, was_new = seal_file(self.pack, self.tmpdir)
        self.assertTrue(was_new)
        manifest = load_manifest(self.tmpdir)
        self.assertEqual(len(manifest["entries"]), 2)
        # The ledger is append-only: the old entry is still there,
        # and the new entry chains after it.
        self.assertEqual(manifest["entries"][1]["previous_seal"],
                         manifest["entries"][0]["seal"])
        self.assertTrue(verify_vault(self.tmpdir)["ok"])

    def test_missing_file_reported(self):
        seal_file(self.pack, self.tmpdir)
        os.remove(self.pack)
        result = verify_vault(self.tmpdir)
        self.assertFalse(result["ok"])
        self.assertEqual(result["missing"],
                         ["evidence/2026-12-04-pack.json"])

    def test_seal_vault_sweeps_evidence_and_reports(self):
        report = os.path.join(self.tmpdir, "reports",
                              "2026-12-04-report.md")
        _write(report, "# DRAFT (NOT SENT)\n")
        sealed = seal_vault(self.tmpdir)
        self.assertEqual(sorted(sealed),
                         ["evidence/2026-12-04-pack.json",
                          "reports/2026-12-04-report.md"])
        self.assertTrue(verify_vault(self.tmpdir)["ok"])
        # A second sweep seals nothing new.
        self.assertEqual(seal_vault(self.tmpdir), [])

    def test_raise_tamper_incident(self):
        incident = raise_tamper_incident(
            self.tmpdir, ["evidence/2026-12-04-pack.json"],
            today="2026-12-04")
        self.assertEqual(incident.status, "TAMPERED_DETECTED")
        self.assertEqual(incident.threat_level, "RED")
        self.assertEqual(incident.threat_score, 100)
        self.assertTrue(any(
            (TAMPER_ALERT % "evidence/2026-12-04-pack.json")
            in n["message"] for n in incident.notes))
        json_path, text_path = incident.save(
            os.path.join(self.tmpdir, "incidents"))
        self.assertTrue(os.path.exists(json_path))
        with open(text_path, encoding="utf-8") as f:
            self.assertIn("TAMPERED_DETECTED", f.read())


if __name__ == "__main__":
    unittest.main()
