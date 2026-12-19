"""Optional, isolated signed ephemeral exchange; RPCs use TLS exclusively."""

import os
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from overlay_node.identity import verify_signature, verify_node_id


class Exchange:
    def __init__(self, identity, remote_id, initiator, *, private=None, nonce=None):
        self.identity = identity
        self.remote_id = remote_id
        if remote_id == identity.node_id:
            raise ValueError("self")
        self.initiator = initiator
        self._secret = private or X25519PrivateKey.generate()
        self.hello = (
            identity.public_key_bytes
            + self._secret.public_key().public_bytes_raw()
            + (nonce or os.urandom(32))
        )
        if len(self.hello) != 96:
            raise ValueError("nonce")
        self.transcript = None

    def prove(self, other):
        if (
            self.transcript is not None
            or len(other) != 96
            or not verify_node_id(other[:32], self.remote_id)
        ):
            raise ValueError("identity")
        self.other = other
        self.transcript = b"overlay-ake-v1/" + (
            self.hello + other if self.initiator else other + self.hello
        )
        return self.identity.sign(self.transcript)

    def finish(self, signature):
        if (
            self._secret is None
            or self.transcript is None
            or not verify_signature(self.other[:32], self.transcript, signature)
        ):
            raise ValueError("proof")
        shared = self._secret.exchange(X25519PublicKey.from_public_bytes(self.other[32:64]))
        self._secret = None
        keys = HKDF(algorithm=SHA256(), length=64, salt=None, info=self.transcript).derive(shared)
        return Channel(keys[:32], keys[32:]) if self.initiator else Channel(keys[32:], keys[:32])


class Channel:
    def __init__(self, send, receive):
        self.sender = AESGCM(send)
        self.reader = AESGCM(receive)
        self.sent = self.received = 0

    def seal(self, data):
        encrypted = self.sender.encrypt(self.sent.to_bytes(12, "big"), data, b"overlay-ake-v1")
        self.sent += 1
        return encrypted

    def open(self, data):
        result = self.reader.decrypt(self.received.to_bytes(12, "big"), data, b"overlay-ake-v1")
        self.received += 1
        return result
