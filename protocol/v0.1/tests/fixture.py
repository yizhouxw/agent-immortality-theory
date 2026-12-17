"""Build fictional handover records. Keys are generated in memory and discarded."""

import json
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "author"
LIFE = "urn:uuid:7b31c406-4bcc-4cb0-8f42-51227d975213"
FIRST = "urn:uuid:13af72cd-a1ef-450f-91a9-b1ad2e4f6552"
NEXT = "urn:uuid:b948b42d-68db-41dc-8e05-1667d6691c8e"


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
        self.keys = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.policy = {"protocol": "ALP/0.1", "life_id": LIFE,
                       "guardian_keys": list(map(public, self.keys)),
                       "threshold": 2, "head": None}
        self.seq = 0

    def append(self, action, representative, signers=(0, 1), **overrides):
        self.seq += 1
        event = {"protocol": "ALP/0.1", "life_id": LIFE, "seq": self.seq,
                 "previous": self.policy["head"], "action": action,
                 "representative": representative,
                 "soul_sha256": sha256(self.soul.read_bytes()).hexdigest(), **overrides}
        raw = write(self.events / f"{self.seq}.json", event)
        signatures = [{"key": public(self.keys[i]),
                       "signature": self.keys[i].sign(b"ALP/0.1 event\0" + raw).hex()}
                      for i in signers]
        write(self.events / f"{self.seq}.proofs.json",
              {"protocol": "ALP/0.1", "signatures": signatures})
        self.policy["head"] = sha256(raw).hexdigest()
        write(self.trust, self.policy)


if __name__ == "__main__":
    import sys
    destination = Path(sys.argv[1])
    destination.mkdir()
    demo = Fixture(destination)
    demo.append("register", FIRST)
    demo.append("pause", None, signers=(1, 2))
    demo.append("resume", NEXT, signers=(1, 2))
