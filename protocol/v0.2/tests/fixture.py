"""Build fictional handover records. Keys are generated in memory and discarded."""

import json
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "author"
LIFE = "urn:uuid:795dc406-4bcc-4cb0-8f42-51227d975213"
FIRST = "urn:uuid:23af72cd-a1ef-450f-91a9-b1ad2e4f6552"
NEXT = "urn:uuid:c948b42d-68db-41dc-8e05-1667d6691c8e"


def write(path, value):
    raw = (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode()
    path.write_bytes(raw)
    return raw


def public(key):
    return key.public_key().public_bytes_raw().hex()


class Fixture:
    def __init__(self, root):
        self.bundle = root / "bundle"
        self.events = self.bundle / "events"
        self.events.mkdir(parents=True, exist_ok=True)
        self.trust = root / "witness" / "trust.json"
        self.trust.parent.mkdir(exist_ok=True)
        self.soul = self.bundle / "soul.json"
        self.soul.write_bytes((EXAMPLE / "bundle" / "soul.json").read_bytes())
        self.keys = [Ed25519PrivateKey.generate() for _ in range(5)]
        self.policy = {"protocol": "ALP/0.2", "life_id": LIFE,
                       "guardian_keys": list(map(public, self.keys[:3])),
                       "threshold": 2, "head": None}
        self.seq = 0
        self.epoch = 1

    def roster(self, indices=(1, 2, 3, 4), threshold=3):
        return {"guardian_keys": [public(self.keys[i]) for i in indices],
                "threshold": threshold}

    def append(self, action, representative, signers=(0, 1), **overrides):
        self.seq += 1
        if action == "register":
            overrides.setdefault("policy", self.roster((0, 1, 2), 2))
        event = {"protocol": "ALP/0.2", "life_id": LIFE, "seq": self.seq, "epoch": self.epoch,
                 "previous": self.policy["head"], "action": action,
                 "representative": representative,
                 "soul_sha256": sha256(self.soul.read_bytes()).hexdigest(), **overrides}
        raw = write(self.events / f"{self.seq}.json", event)
        signatures = [{"key": public(self.keys[i]),
                       "signature": self.keys[i].sign(b"ALP/0.2 event\0" + raw).hex()}
                      for i in signers]
        write(self.events / f"{self.seq}.proofs.json",
              {"protocol": "ALP/0.2", "signatures": signatures})
        self.policy["head"] = sha256(raw).hexdigest()
        write(self.trust, self.policy)
        if action == "accept":
            self.epoch += 1


if __name__ == "__main__":
    import sys
    destination = Path(sys.argv[1])
    destination.mkdir()
    demo = Fixture(destination)
    demo.append("register", FIRST)
    demo.append("pause", None, signers=(1, 2))
    demo.append("propose", None, (1, 2), policy=demo.roster())
    demo.append("accept", None, (2, 3, 4))
    demo.append("resume", NEXT, (1, 3, 4))
