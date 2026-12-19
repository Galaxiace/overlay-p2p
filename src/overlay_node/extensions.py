"""Namespaced signed aliases and measured relay quality."""

import hashlib
import ipaddress
import unicodedata
from dataclasses import dataclass, replace
from overlay_node.identity import verify_signature, node_id_from_public_key


@dataclass(frozen=True)
class Alias:
    name: str
    key: bytes
    version: int
    signature: bytes = b""

    @property
    def dht_key(self):
        normalized = unicodedata.normalize("NFKC", self.name).strip().casefold()
        if not 1 <= len(normalized) <= 64 or not normalized.replace("-", "").isalnum():
            raise ValueError("alias")
        return hashlib.sha256(b"alias-v1:" + normalized.encode()).digest()

    @property
    def owner(self):
        return node_id_from_public_key(self.key)

    def signed(self):
        return b"alias-v1:" + self.dht_key + self.owner + self.version.to_bytes(8, "big")

    @classmethod
    def issue(cls, name, identity, version):
        a = cls(name, identity.public_key_bytes, version)
        return replace(a, signature=identity.sign(a.signed()))

    @staticmethod
    def resolve(records, pinned_owner):
        valid = [
            a
            for a in records
            if a.owner == pinned_owner and verify_signature(a.key, a.signed(), a.signature)
        ]
        if len({a.dht_key for a in valid}) != 1:
            raise ValueError("Unknown or ambiguous alias")
        return max(valid, key=lambda a: a.version)


@dataclass
class Profile:
    address: str
    successes: int = 0
    failures: int = 0
    streak: int = 0
    latency: float = 0
    reliability: float = 1

    @property
    def subnet(self):
        ip = ipaddress.ip_address(self.address)
        return str(ipaddress.ip_network((ip, 24 if ip.version == 4 else 64), strict=False))

    def observe(self, ms, ok):
        self.latency = ms if not self.successes + self.failures else 0.75 * self.latency + 0.25 * ms
        self.reliability = 0.75 * self.reliability + 0.25 * int(ok)
        self.streak = 0 if ok else self.streak + 1
        self.successes += int(ok)
        self.failures += int(not ok)

    def cost(self, used):
        return (
            self.latency
            + 100 * (1 - self.reliability)
            + 25 * self.streak
            + 10 * (self.subnet in used)
        )
