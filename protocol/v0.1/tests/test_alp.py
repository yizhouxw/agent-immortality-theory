import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

import verify
from fixture import EXAMPLE, FIRST, NEXT, Fixture, write


def load(path):
    return json.loads(path.read_bytes())


class Handover(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.f = Fixture(Path(tmp.name))

    def check(self):
        return verify.verify(self.f.bundle, self.f.trust)

    def reject(self, reason):
        with self.assertRaisesRegex(verify.Rejected, f"^{reason}$"):
            self.check()

    def test_published_example(self):
        schema = load(Path(verify.__file__).with_name("schema.json"))
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        for path in EXAMPLE.rglob("*.json"):
            validator.validate(load(path))
        report = verify.verify(EXAMPLE / "bundle", EXAMPLE / "witness/trust.json")
        self.assertEqual(report, {
            "mode": "review_only", "seq": 3, "state": "active",
            "representative": NEXT, "pending": 1,
            "life_id": "urn:uuid:7b31c406-4bcc-4cb0-8f42-51227d975213",
            "head": "7c84538d170af62d62928066f302191a32a80cbfad15c10f836dc4a590fccd76",
        })

    def test_snapshot_then_handover_without_first_guardian(self):
        self.f.append("register", FIRST)
        soul = load(self.f.soul)
        soul["relationships"][0]["contact"] = "blocked"
        write(self.f.soul, soul)
        self.f.append("snapshot", FIRST)
        self.f.append("pause", None, signers=(1, 2))
        self.assertEqual(self.check()["state"], "paused")
        self.assertIsNone(self.check()["representative"])
        self.f.append("resume", NEXT, signers=(1, 2))
        self.assertEqual(self.check()["representative"], NEXT)
        self.assertEqual(self.check()["mode"], "review_only")

    def test_signed_old_archive_after_pause(self):
        self.f.append("register", FIRST)
        self.f.append("pause", None)
        for path in self.f.events.glob("2.*"):
            path.unlink()
        self.reject("unconfirmed_head")

    def test_old_bundle_and_old_trust_against_local_checkpoint(self):
        self.f.append("register", FIRST)
        old_trust = self.f.trust.read_bytes()
        checkpoint = self.f.trust.with_name("accepted.json")
        write(checkpoint, self.check())
        self.f.append("pause", None)
        paused = verify.verify(self.f.bundle, self.f.trust, checkpoint)
        write(checkpoint, paused)
        self.f.trust.write_bytes(old_trust)
        for path in self.f.events.glob("2.*"):
            path.unlink()
        # Without a separately retained checkpoint both old files are self-consistent.
        self.assertEqual(self.check()["seq"], 1)
        with self.assertRaisesRegex(verify.Rejected, "rollback"):
            verify.verify(self.f.bundle, self.f.trust, checkpoint)

    def test_signed_fork_against_local_checkpoint(self):
        self.f.append("register", FIRST)
        checkpoint = self.f.trust.with_name("accepted.json")
        write(checkpoint, self.check())
        self.f.seq = 0
        self.f.append("register", NEXT, previous=None)
        self.f.append("pause", None)
        with self.assertRaisesRegex(verify.Rejected, "conflicting_history"):
            verify.verify(self.f.bundle, self.f.trust, checkpoint)

    def test_terminated_even_if_soul_is_missing(self):
        self.f.append("register", FIRST)
        self.f.append("terminate", None)
        self.f.soul.unlink()
        self.reject("terminated")

    def test_terminated_cannot_resume(self):
        self.f.append("register", FIRST)
        self.f.append("terminate", None)
        self.f.append("resume", NEXT)
        self.reject("bad_transition")

    def test_snapshot_cannot_transfer_authority(self):
        self.f.append("register", FIRST)
        self.f.append("snapshot", NEXT)
        self.reject("bad_transition")

    def test_cannot_reuse_old_representative(self):
        self.f.append("register", FIRST)
        self.f.append("pause", None)
        self.f.append("resume", FIRST)
        self.reject("invalid_representative")

    def test_cannot_replace_soul_during_pause(self):
        self.f.append("register", FIRST)
        self.f.append("pause", None, soul_sha256="1" * 64)
        self.reject("unexpected_snapshot_change")

    def test_valid_signatures_wrong_life(self):
        self.f.append("register", FIRST, life_id=NEXT)
        self.reject("wrong_life")

    def test_event_bytes_must_match_signature(self):
        self.f.append("register", FIRST)
        event = self.f.events / "1.json"
        event.write_bytes(event.read_bytes() + b" ")
        self.reject("invalid_signature")

    def test_missing_event(self):
        self.f.append("register", FIRST)
        self.f.append("pause", None)
        (self.f.events / "1.json").unlink()
        self.reject("history_gap_or_extra_file")

    def test_wrong_predecessor(self):
        self.f.append("register", FIRST)
        self.f.append("pause", None, previous="0" * 64)
        self.reject("broken_history")

    def test_duplicate_signer(self):
        self.f.append("register", FIRST, signers=(0, 0))
        self.reject("invalid_signer")

    def test_below_threshold(self):
        self.f.append("register", FIRST, signers=(1,))
        self.reject("invalid_proofs")

    def test_cannot_weaken_policy(self):
        self.f.append("register", FIRST)
        write(self.f.trust, {**self.f.policy, "threshold": 1})
        self.reject("invalid_trust")

    def test_cannot_require_all_guardians(self):
        self.f.append("register", FIRST)
        write(self.f.trust, {**self.f.policy, "threshold": 3})
        self.reject("invalid_threshold")

    def test_trust_inside_bundle(self):
        self.f.append("register", FIRST)
        self.f.trust = self.f.trust.rename(self.f.bundle / "trust.json")
        self.reject("embedded_trust")

    def test_tampered_soul(self):
        self.f.append("register", FIRST)
        self.f.soul.write_bytes(self.f.soul.read_bytes() + b" ")
        self.reject("snapshot_mismatch")

    def test_unresolved_commitment(self):
        soul = load(self.f.soul)
        soul["relationships"] = []
        write(self.f.soul, soul)
        self.f.append("register", FIRST)
        self.reject("unknown_party")

    def test_unknown_protocol(self):
        self.f.append("register", FIRST, protocol="ALP/0.2")
        self.reject("invalid_event")

    def test_ambiguous_json(self):
        self.f.append("register", FIRST)
        self.f.soul.write_text('{"x":1,"x":2}')
        self.reject("duplicate_field")

    def test_cli_fails_closed_without_printing_archive(self):
        self.f.append("register", FIRST)
        self.f.soul.write_bytes(b"private malformed input")
        proc = subprocess.run([sys.executable, verify.__file__, self.f.bundle,
                               "--trust", self.f.trust], capture_output=True)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(proc.stdout), {"mode": "blocked", "reason": "unreadable_input"})
        self.assertFalse(proc.stderr)
