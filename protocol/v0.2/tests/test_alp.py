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
            "protocol": "ALP/0.2", "epoch": 2, "proposed": None,
            "policy": load(EXAMPLE / "bundle/events/3.json")["policy"],
            "mode": "review_only", "seq": 5, "state": "active",
            "representative": NEXT, "pending": 1,
            "life_id": "urn:uuid:795dc406-4bcc-4cb0-8f42-51227d975213",
            "head": "16418ee8f915f3421a11520dea9bee8a9dc1002c918064c82add695703e954fc",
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
        self.f.append("register", FIRST, protocol="ALP/0.1")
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

    def pause(self):
        self.f.append("register", FIRST)
        self.f.append("pause", None)

    def propose(self):
        self.pause()
        self.f.append("propose", None, policy=self.f.roster())

    def rotate(self):
        self.propose()
        self.f.append("accept", None, (1, 3, 4))

    def test_pending_and_effective_boundary(self):
        self.propose()
        pending = self.check()
        self.assertEqual(pending["epoch"], 1)
        self.assertEqual(pending["policy"]["threshold"], 2)
        self.assertEqual(pending["proposed"], self.f.roster())
        self.f.append("accept", None, (2, 3, 4))
        accepted = self.check()
        self.assertEqual(accepted["state"], "paused")
        self.assertEqual(accepted["epoch"], 2)
        self.assertEqual(accepted["policy"], self.f.roster())
        self.assertIsNone(accepted["proposed"])

    def test_replay_old_proofs(self):
        self.rotate()
        self.f.append("resume", NEXT, (1, 3, 4))
        (self.f.events / "5.proofs.json").write_bytes(
            (self.f.events / "1.proofs.json").read_bytes())
        self.reject("invalid_signer")

    def test_retired_signature_even_with_quorum(self):
        self.rotate()
        self.f.append("terminate", None, (1, 3, 4, 0))
        self.reject("invalid_signer")

    def test_retired_key_cannot_return(self):
        self.rotate()
        self.f.append("propose", None, (1, 3, 4), policy=self.f.roster((0, 1, 2), 2))
        self.reject("retired_key")

    def test_old_threshold_expired(self):
        self.rotate()
        self.f.append("resume", NEXT, (1, 2))
        self.reject("insufficient_signatures")

    def test_threshold_only_change(self):
        self.pause()
        ids = (0, 1, 2, 3, 4)
        self.f.append("propose", None, policy=self.f.roster(ids, 4))
        self.f.append("accept", None, (0, 1, 3, 4))
        self.f.append("propose", None, (0, 1, 2, 3), policy=self.f.roster(ids, 3))
        self.f.append("accept", None, (0, 1, 2))
        self.f.append("resume", NEXT, (0, 1, 2))
        self.assertEqual(self.check()["epoch"], 3)

    def test_new_guardians_cannot_propose(self):
        self.pause()
        self.f.append("propose", None, (2, 3, 4), policy=self.f.roster())
        self.reject("invalid_signer")

    def test_invalid_proposed_threshold(self):
        self.pause()
        self.f.append("propose", None, policy=self.f.roster(threshold=2))
        self.reject("invalid_threshold")

    def test_missing_new_guardian(self):
        self.propose()
        self.f.append("accept", None, (1, 2, 3))
        self.reject("missing_new_guardian")

    def test_stale_epoch(self):
        self.rotate()
        self.f.append("resume", NEXT, (1, 3, 4), epoch=1)
        self.reject("wrong_epoch")

    def test_competing_proposal(self):
        self.propose()
        self.f.append("propose", None, policy=self.f.roster((0, 2, 3), 2))
        self.reject("handover_pending")

    def test_competing_signed_rotations(self):
        self.rotate()
        checkpoint = self.f.trust.with_name("accepted.json")
        write(checkpoint, self.check())
        self.f.seq, self.f.epoch = 2, 1
        previous = load(self.f.events / "3.json")["previous"]
        self.f.append("propose", None, previous=previous, policy=self.f.roster((0, 2, 3), 2))
        self.f.append("accept", None, (0, 3))
        self.f.append("resume", NEXT, (2, 3))
        self.assertEqual(self.check()["epoch"], 2)
        with self.assertRaisesRegex(verify.Rejected, "conflicting_history"):
            verify.verify(self.f.bundle, self.f.trust, checkpoint)

    def test_termination_overrides_pending(self):
        self.propose()
        self.f.append("terminate", None)
        self.f.soul.write_bytes(b"unreadable")
        self.reject("terminated")
        self.f.append("accept", None, (1, 3, 4))
        self.reject("bad_transition")

    def test_nominees_cannot_terminate(self):
        self.propose()
        self.f.append("terminate", None, (1, 3, 4))
        self.reject("invalid_signer")

    def test_no_resume_during_rotation(self):
        self.propose()
        self.f.append("resume", NEXT)
        self.reject("handover_pending")
