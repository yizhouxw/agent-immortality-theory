"""Offline ALP/0.2 verifier. No network access, decryption or agent execution."""

import argparse
import json
import sys
from hashlib import sha256
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator

DOMAIN = b"ALP/0.2 event\x00"
DEFS = json.loads(Path(__file__).with_name("schema.json").read_bytes())["$defs"]
VALIDATORS = {
    kind: Draft202012Validator({"$defs": DEFS, "$ref": f"#/$defs/{kind}"})
    for kind in ("trust", "event", "proofs", "soul")
}


class Rejected(ValueError):
    pass


def require(condition, code):
    if not condition:
        raise Rejected(code)


def unique_fields(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate_field")
        result[key] = value
    return result


def invalid_number(_):
    raise Rejected("invalid_number")


def read(path, kind):
    require(path.is_file() and not path.is_symlink(), "missing_or_unsafe_file")
    raw = path.read_bytes()
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields,
                     parse_float=invalid_number, parse_constant=invalid_number)
    if kind == "checkpoint":
        require(isinstance(obj, dict) and obj.get("mode") == "review_only"
                and obj.get("protocol") == "ALP/0.2"
                and type(obj.get("seq")) is int and obj["seq"] >= 1
                and isinstance(obj.get("head"), str), "invalid_checkpoint")
    else:
        require(VALIDATORS[kind].is_valid(obj), f"invalid_{kind}")
    # Reject unpaired UTF-16 surrogate escapes accepted by the JSON decoder.
    json.dumps(obj, ensure_ascii=False).encode("utf-8")
    return obj, raw


def check_policy(policy):
    count = len(policy["guardian_keys"])
    require(count // 2 < policy["threshold"] < count, "invalid_threshold")


def check_signatures(raw, proofs, policy):
    seen = set()
    for proof in proofs["signatures"]:
        key = proof["key"]
        require(key in policy["guardian_keys"] and key not in seen, "invalid_signer")
        seen.add(key)
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key))
        try:
            public.verify(bytes.fromhex(proof["signature"]), DOMAIN + raw)
        except InvalidSignature:
            raise Rejected("invalid_signature") from None
    require(len(seen) >= policy["threshold"], "insufficient_signatures")
    return seen


def check_history(folder, trust, checkpoint):
    require(folder.is_dir() and not folder.is_symlink(), "missing_history")
    files = {p.name for p in folder.iterdir()}
    state, rep, digest, head = "new", None, None, None
    policy = {k: trust[k] for k in ("guardian_keys", "threshold")}
    check_policy(policy)
    epoch, proposed = 1, None
    retired = set()
    prior_reps = set()
    seq = 0
    while files:
        seq += 1
        event_name, proofs_name = f"{seq}.json", f"{seq}.proofs.json"
        require({event_name, proofs_name} <= files, "history_gap_or_extra_file")
        files.difference_update((event_name, proofs_name))
        event, raw = read(folder / event_name, "event")
        require(event["life_id"] == trust["life_id"], "wrong_life")
        require(event["seq"] == seq and event["previous"] == head, "broken_history")
        proofs, _ = read(folder / proofs_name, "proofs")

        action, target = event["action"], event["representative"]
        require(state != "terminated", "bad_transition")
        require(event["epoch"] == epoch, "wrong_epoch")
        if proposed is not None:
            require(action in ("accept", "terminate"), "handover_pending")

        # Only acceptance uses the proposed quorum. Its previous digest
        # commits to the entire proposal, including the new threshold.
        if action == "accept":
            require(proposed is not None and target is None, "bad_transition")
        signed = check_signatures(raw, proofs, proposed if action == "accept" else policy)

        if action == "accept":
            old, new = set(policy["guardian_keys"]), set(proposed["guardian_keys"])
            require(new - old <= signed, "missing_new_guardian")
            retired.update(old - new)
            policy, proposed = proposed, None
            epoch += 1
        elif action == "propose":
            require(state == "paused" and target is None, "bad_transition")
            proposed = event["policy"]
            check_policy(proposed)
            keys = set(proposed["guardian_keys"])
            require(keys.isdisjoint(retired), "retired_key")
            require(keys != set(policy["guardian_keys"]) or
                    proposed["threshold"] != policy["threshold"], "unchanged_policy")
        elif action in ("register", "resume"):
            if action == "register":
                require(event["policy"] == policy, "wrong_initial_policy")
            require(state == ("new" if action == "register" else "paused"), "bad_transition")
            require(target and target != trust["life_id"] and target not in prior_reps,
                    "invalid_representative")
            prior_reps.add(target)
            state = "active"
        elif action == "snapshot":
            require(state == "active" and target == rep, "bad_transition")
        elif action == "pause":
            require(state == "active" and target is None, "bad_transition")
            state = "paused"
        elif action == "terminate":
            require(state in ("active", "paused") and target is None, "bad_transition")
            state = "terminated"
        else:
            raise Rejected("unknown_action")
        if action not in ("register", "snapshot"):
            require(event["soul_sha256"] == digest, "unexpected_snapshot_change")
        rep, digest, head = target, event["soul_sha256"], sha256(raw).hexdigest()

        if checkpoint and checkpoint["seq"] == seq:
            require(head == checkpoint["head"], "conflicting_history")

    require(not checkpoint or seq >= checkpoint["seq"], "rollback")
    require(head == trust["head"], "unconfirmed_head")
    return state, rep, digest, seq, epoch, policy, proposed


def verify(bundle, trust_path, checkpoint_path=None):
    require(bundle.is_dir() and not bundle.is_symlink(), "missing_or_unsafe_bundle")
    require(not trust_path.resolve().is_relative_to(bundle.resolve()), "embedded_trust")
    trust, _ = read(trust_path, "trust")
    checkpoint = None
    if checkpoint_path is not None:
        require(not checkpoint_path.resolve().is_relative_to(bundle.resolve()), "embedded_checkpoint")
        checkpoint, _ = read(checkpoint_path, "checkpoint")
        require(checkpoint.get("life_id") == trust["life_id"], "wrong_life")
    state, rep, digest, seq, epoch, policy, proposed = check_history(bundle / "events", trust, checkpoint)
    # Never open a terminated archive, even if the sender included the data.
    require(state != "terminated", "terminated")
    require({p.name for p in bundle.iterdir()} == {"events", "soul.json"}, "invalid_bundle")
    soul, raw = read(bundle / "soul.json", "soul")
    require(sha256(raw).hexdigest() == digest, "snapshot_mismatch")
    require(soul["life_id"] == trust["life_id"], "wrong_life")
    parties = {r["ref"] for r in soul["relationships"]}
    tasks = soul["commitments"]
    require(len(parties) == len(soul["relationships"]), "duplicate_party")
    require(len({t["id"] for t in tasks}) == len(tasks), "duplicate_commitment")
    require(all(t["party"] in parties for t in tasks), "unknown_party")
    return {"protocol": "ALP/0.2", "epoch": epoch, "policy": policy,
            "proposed": proposed, "mode": "review_only", "life_id": trust["life_id"], "seq": seq,
            "state": state, "representative": rep, "head": trust["head"],
            "pending": sum(t["status"] == "pending" for t in tasks)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--trust", type=Path, required=True)
    parser.add_argument("--checkpoint", type=Path, help="Previously accepted local report")
    args = parser.parse_args()
    try:
        report = verify(args.bundle, args.trust, args.checkpoint)
    except Rejected as error:
        report = {"mode": "blocked", "reason": str(error)}
    except (OSError, ValueError, RecursionError):
        report = {"mode": "blocked", "reason": "unreadable_input"}
    print(json.dumps(report))
    return 0 if report["mode"] == "review_only" else 1


if __name__ == "__main__":
    sys.exit(main())
