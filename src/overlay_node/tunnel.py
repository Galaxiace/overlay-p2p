"""Fixed-hop protected message tunnels for coursework stage 5."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from overlay_node.identity import NodeIdentity, verify_node_id, verify_signature
from overlay_node.routing import Contact

TUNNEL_BUILD_REQUEST = 20
TUNNEL_BUILD_RESPONSE = 21
TUNNEL_DATA_REQUEST = 22
TUNNEL_DATA_RESPONSE = 23
TUNNEL_CLOSE_REQUEST = 24
TUNNEL_CLOSE_RESPONSE = 25
TUNNEL_KEY_FILE = "tunnel_x25519.key"


class TunnelError(ValueError):
    """Invalid tunnel route, state transition, or protected message."""


class TunnelState(str, Enum):
    BUILDING = "BUILDING"
    ACTIVE = "ACTIVE"
    DEGRADED = "DEGRADED"
    CLOSING = "CLOSING"
    DEAD = "DEAD"


_ALLOWED_TRANSITIONS = {
    TunnelState.BUILDING: {
        TunnelState.ACTIVE,
        TunnelState.DEGRADED,
        TunnelState.CLOSING,
        TunnelState.DEAD,
    },
    TunnelState.ACTIVE: {TunnelState.DEGRADED, TunnelState.CLOSING},
    TunnelState.DEGRADED: {TunnelState.CLOSING, TunnelState.DEAD},
    TunnelState.CLOSING: {TunnelState.DEAD},
    TunnelState.DEAD: set(),
}


@dataclass
class TunnelLifecycle:
    tunnel_id: bytes
    state: TunnelState = TunnelState.BUILDING
    events: list[dict[str, Any]] = field(default_factory=list)

    def transition(self, new_state: TunnelState, reason: str) -> None:
        initial_build = (
            self.state is TunnelState.BUILDING
            and new_state is TunnelState.BUILDING
            and not self.events
        )
        if new_state not in _ALLOWED_TRANSITIONS[self.state] and not initial_build:
            raise TunnelError(f"Недопустимый переход {self.state.value} -> {new_state.value}")
        self.state = new_state
        self.events.append(
            {
                "state": new_state.value,
                "reason": reason,
                "time_utc": datetime.now(timezone.utc).isoformat(),
            }
        )
        print(
            f"FSM tunnel={self.tunnel_id.hex()} state={new_state.value} "
            f"reason={reason} time={self.events[-1]['time_utc']}"
        )


@dataclass(frozen=True)
class TunnelRoute:
    tunnel_id: bytes
    origin_node_id: bytes
    relays: tuple[Contact, ...]
    destination: Contact
    ttl_seconds: int = 300
    max_hops: int = 8
    created_at: int = field(default_factory=lambda: int(time.time()))

    def __post_init__(self) -> None:
        self.validate()

    @property
    def expires_at(self) -> int:
        return self.created_at + self.ttl_seconds

    def validate(self, now: int | None = None) -> None:
        if len(self.tunnel_id) != 16:
            raise TunnelError("tunnel_id должен занимать 16 байт")
        if len(self.origin_node_id) != 32 or len(self.destination.node_id) != 32:
            raise TunnelError("NodeID туннеля должен занимать 32 байта")
        if len(self.relays) < 2:
            raise TunnelError("Маршрут должен содержать минимум два ретранслятора")
        if self.ttl_seconds <= 0 or self.max_hops < 1 or self.created_at <= 0:
            raise TunnelError("TTL, max_hops и время создания должны быть положительными")
        if len(self.relays) + 1 > self.max_hops:
            raise TunnelError("Цепочка превышает max_hops с учётом узла назначения")
        node_ids = [
            self.origin_node_id,
            *(relay.node_id for relay in self.relays),
            self.destination.node_id,
        ]
        if len(set(node_ids)) != len(node_ids):
            raise TunnelError("Маршрут содержит петлю или повторяющийся NodeID")
        current_time = int(time.time()) if now is None else now
        if self.expires_at <= current_time:
            raise TunnelError("Срок действия туннеля истёк")

    def to_dict(self) -> dict[str, Any]:
        return {
            "tunnel_id": self.tunnel_id.hex(),
            "origin_node_id": self.origin_node_id.hex(),
            "relays": [_contact_dict(contact) for contact in self.relays],
            "destination": _contact_dict(self.destination),
            "ttl_seconds": self.ttl_seconds,
            "max_hops": self.max_hops,
            "created_at": self.created_at,
        }

    def to_payload(self) -> bytes:
        return _json_bytes(self.to_dict())

    @classmethod
    def from_payload(cls, payload: bytes) -> "TunnelRoute":
        data = _decode_json(payload)
        relays = data.get("relays")
        if not isinstance(relays, list):
            raise TunnelError("relays должен быть списком")
        return cls(
            tunnel_id=_hex(data, "tunnel_id", 16),
            origin_node_id=_hex(data, "origin_node_id", 32),
            relays=tuple(_contact_from_dict(item) for item in relays),
            destination=_contact_from_dict(data.get("destination")),
            ttl_seconds=_int(data, "ttl_seconds", minimum=1),
            max_hops=_int(data, "max_hops", minimum=1),
            created_at=_int(data, "created_at", minimum=1),
        )


@dataclass(frozen=True)
class EncryptedTunnelMessage:
    tunnel_id: bytes
    message_id: bytes
    source_node_id: bytes
    source_public_key: bytes
    destination_node_id: bytes
    ephemeral_public_key: bytes
    nonce: bytes
    ciphertext: bytes
    expires_at: int
    max_hops: int
    hop_index: int = 0
    signature: bytes = b""

    def __post_init__(self) -> None:
        if len(self.tunnel_id) != 16 or len(self.message_id) != 16:
            raise TunnelError("tunnel_id и message_id должны занимать по 16 байт")
        if any(
            len(value) != 32
            for value in (
                self.source_node_id,
                self.source_public_key,
                self.destination_node_id,
                self.ephemeral_public_key,
            )
        ):
            raise TunnelError("NodeID и X25519/Ed25519 ключи должны занимать 32 байта")
        if len(self.nonce) != 12 or len(self.signature) not in {0, 64}:
            raise TunnelError("Некорректная длина nonce или подписи сообщения")
        if self.expires_at <= 0 or self.max_hops < 1 or self.hop_index < 0:
            raise TunnelError("Некорректный TTL, max_hops или номер хопа")

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "tunnel_id": self.tunnel_id.hex(),
            "message_id": self.message_id.hex(),
            "source_node_id": self.source_node_id.hex(),
            "source_public_key": self.source_public_key.hex(),
            "destination_node_id": self.destination_node_id.hex(),
            "ephemeral_public_key": self.ephemeral_public_key.hex(),
            "nonce": self.nonce.hex(),
            "ciphertext": self.ciphertext.hex(),
            "expires_at": self.expires_at,
            "max_hops": self.max_hops,
            "hop_index": self.hop_index,
        }

    def signed_bytes(self) -> bytes:
        # Hop index is mutable routing metadata and is intentionally excluded.
        signed = self.unsigned_dict()
        signed.pop("hop_index")
        return _json_bytes(signed)

    def to_payload(self) -> bytes:
        return _json_bytes({**self.unsigned_dict(), "signature": self.signature.hex()})

    def with_hop_index(self, hop_index: int) -> "EncryptedTunnelMessage":
        return EncryptedTunnelMessage(
            self.tunnel_id,
            self.message_id,
            self.source_node_id,
            self.source_public_key,
            self.destination_node_id,
            self.ephemeral_public_key,
            self.nonce,
            self.ciphertext,
            self.expires_at,
            self.max_hops,
            hop_index,
            self.signature,
        )

    @classmethod
    def from_payload(cls, payload: bytes) -> "EncryptedTunnelMessage":
        data = _decode_json(payload)
        return cls(
            tunnel_id=_hex(data, "tunnel_id", 16),
            message_id=_hex(data, "message_id", 16),
            source_node_id=_hex(data, "source_node_id", 32),
            source_public_key=_hex(data, "source_public_key", 32),
            destination_node_id=_hex(data, "destination_node_id", 32),
            ephemeral_public_key=_hex(data, "ephemeral_public_key", 32),
            nonce=_hex(data, "nonce", 12),
            ciphertext=_hex(data, "ciphertext", None),
            expires_at=_int(data, "expires_at", minimum=1),
            max_hops=_int(data, "max_hops", minimum=1),
            hop_index=_int(data, "hop_index", minimum=0),
            signature=_hex(data, "signature", 64),
        )


class TunnelIdentity:
    """Persistent X25519 endpoint key used only for end-to-end tunnel encryption."""

    def __init__(self, private_key: X25519PrivateKey) -> None:
        self.private_key = private_key

    @property
    def public_key_bytes(self) -> bytes:
        return self.private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    @classmethod
    def load_or_create(cls, state_dir: str | Path) -> "TunnelIdentity":
        directory = Path(state_dir)
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / TUNNEL_KEY_FILE
        if path.exists():
            raw = path.read_bytes()
            if len(raw) != 32:
                raise TunnelError(f"Файл ключа туннеля повреждён: {path}")
            return cls(X25519PrivateKey.from_private_bytes(raw))
        private = X25519PrivateKey.generate()
        raw = private.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        fd, temporary = tempfile.mkstemp(prefix=".tunnel-key-", dir=directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        return cls(private)


def seal_message(
    identity: NodeIdentity,
    destination_public_key: bytes,
    tunnel_id: bytes,
    destination_node_id: bytes,
    plaintext: bytes,
    message_id: bytes | None = None,
    expires_at: int | None = None,
    max_hops: int = 8,
) -> EncryptedTunnelMessage:
    if len(destination_public_key) != 32:
        raise TunnelError("Открытый X25519 ключ получателя должен занимать 32 байта")
    ephemeral = X25519PrivateKey.generate()
    shared_secret = ephemeral.exchange(X25519PublicKey.from_public_bytes(destination_public_key))
    msg_id = secrets.token_bytes(16) if message_id is None else message_id
    expiry = int(time.time()) + 300 if expires_at is None else expires_at
    nonce = secrets.token_bytes(12)
    aad = _message_aad(tunnel_id, msg_id, identity.node_id, destination_node_id, expiry, max_hops)
    key = HKDF(
        algorithm=SHA256(),
        length=32,
        salt=tunnel_id,
        info=b"overlay-p2p/tunnel/e2e/v1" + identity.node_id + destination_node_id,
    ).derive(shared_secret)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    envelope = EncryptedTunnelMessage(
        tunnel_id=tunnel_id,
        message_id=msg_id,
        source_node_id=identity.node_id,
        source_public_key=identity.public_key_bytes,
        destination_node_id=destination_node_id,
        ephemeral_public_key=ephemeral.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ),
        nonce=nonce,
        ciphertext=ciphertext,
        expires_at=expiry,
        max_hops=max_hops,
    )
    return EncryptedTunnelMessage(
        **{**envelope.__dict__, "signature": identity.sign(envelope.signed_bytes())}
    )


def open_message(
    identity: NodeIdentity, tunnel_identity: TunnelIdentity, message: EncryptedTunnelMessage
) -> bytes:
    if message.expires_at <= int(time.time()):
        raise TunnelError("Срок действия сообщения истёк")
    if message.destination_node_id != identity.node_id:
        raise TunnelError("Сообщение адресовано другому NodeID")
    if not verify_node_id(message.source_public_key, message.source_node_id):
        raise TunnelError("Подписант не соответствует NodeID отправителя")
    if not verify_signature(message.source_public_key, message.signed_bytes(), message.signature):
        raise TunnelError("Подпись сквозного сообщения недействительна")
    shared_secret = tunnel_identity.private_key.exchange(
        X25519PublicKey.from_public_bytes(message.ephemeral_public_key)
    )
    key = HKDF(
        algorithm=SHA256(),
        length=32,
        salt=message.tunnel_id,
        info=b"overlay-p2p/tunnel/e2e/v1" + message.source_node_id + message.destination_node_id,
    ).derive(shared_secret)
    aad = _message_aad(
        message.tunnel_id,
        message.message_id,
        message.source_node_id,
        message.destination_node_id,
        message.expires_at,
        message.max_hops,
    )
    try:
        return AESGCM(key).decrypt(message.nonce, message.ciphertext, aad)
    except InvalidTag as exc:
        raise TunnelError("Сквозная проверка целостности сообщения не прошла") from exc


class TunnelInbox:
    """Persistent endpoint deduplication and local received-message history."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute(
                """CREATE TABLE IF NOT EXISTS received_messages (
                    source_node_id BLOB NOT NULL,
                    message_id BLOB NOT NULL,
                    digest BLOB NOT NULL,
                    plaintext BLOB NOT NULL,
                    received_at INTEGER NOT NULL,
                    PRIMARY KEY (source_node_id, message_id)
                ) WITHOUT ROWID"""
            )

    def accept(self, message: EncryptedTunnelMessage, plaintext: bytes, receiver=None) -> bool:
        digest = hashlib.sha256(plaintext).digest()
        with sqlite3.connect(self.path, timeout=10.0) as connection:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT digest FROM received_messages WHERE source_node_id=? AND message_id=?",
                (message.source_node_id, message.message_id),
            ).fetchone()
            if row is not None:
                if row[0] != digest:
                    raise TunnelError("message_id повторно использован с другим ciphertext")
            else:
                connection.execute(
                    "INSERT INTO received_messages VALUES (?, ?, ?, ?, ?)",
                    (
                        message.source_node_id,
                        message.message_id,
                        digest,
                        plaintext,
                        int(time.time()),
                    ),
                )
            if receiver is not None:
                block, _ = receiver.stage(connection, message.source_node_id, plaintext)
            connection.commit()
        if receiver is not None:
            receiver.materialize(block.transfer_id)
        return row is None

    def contains(self, source_node_id: bytes, message_id: bytes) -> bool:
        """Check a durable message key before invoking an application handler."""
        with sqlite3.connect(self.path, timeout=10.0) as connection:
            row = connection.execute(
                "SELECT 1 FROM received_messages WHERE source_node_id=? AND message_id=?",
                (source_node_id, message_id),
            ).fetchone()
        return row is not None


class TunnelHistory:
    """Local sender-side result history keyed by message_id."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path) as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS sent_messages (
                    message_id BLOB PRIMARY KEY,
                    tunnel_id BLOB NOT NULL,
                    status TEXT NOT NULL,
                    acknowledgement TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                )"""
            )

    def record(
        self, message_id: bytes, tunnel_id: bytes, status: str, acknowledgement: str
    ) -> None:
        with sqlite3.connect(self.path, timeout=10.0) as connection:
            connection.execute(
                "INSERT INTO sent_messages VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(message_id) DO UPDATE SET tunnel_id=excluded.tunnel_id, "
                "status=excluded.status, acknowledgement=excluded.acknowledgement, "
                "updated_at=excluded.updated_at",
                (message_id, tunnel_id, status, acknowledgement, int(time.time())),
            )
            connection.commit()


def choose_route(candidates: list[tuple[TunnelRoute, float]]) -> tuple[TunnelRoute, float]:
    """Pick the lowest-latency valid candidate; reject invalid routes with a reason."""
    valid: list[tuple[TunnelRoute, float]] = []
    for route, score_ms in candidates:
        try:
            route.validate()
        except TunnelError as exc:
            print(f"Кандидат отклонён: {exc}")
            continue
        if score_ms < 0:
            print("Кандидат отклонён: отрицательная измеренная задержка")
            continue
        valid.append((route, score_ms))
    if not valid:
        raise TunnelError("Нет пригодного маршрута")
    return min(valid, key=lambda item: (item[1], item[0].tunnel_id))


def _message_aad(
    tunnel_id: bytes,
    message_id: bytes,
    source_id: bytes,
    destination_id: bytes,
    expires_at: int,
    max_hops: int,
) -> bytes:
    return _json_bytes(
        {
            "tunnel_id": tunnel_id.hex(),
            "message_id": message_id.hex(),
            "source_node_id": source_id.hex(),
            "destination_node_id": destination_id.hex(),
            "expires_at": expires_at,
            "max_hops": max_hops,
        }
    )


def _contact_dict(contact: Contact) -> dict[str, Any]:
    return {
        "node_id": contact.node_id.hex(),
        "host": contact.address[0],
        "port": contact.address[1],
    }


def _contact_from_dict(value: Any) -> Contact:
    if not isinstance(value, dict):
        raise TunnelError("Контакт туннеля должен быть объектом")
    node_id = _hex(value, "node_id", 32)
    host = value.get("host")
    port = value.get("port")
    if (
        not isinstance(host, str)
        or not host
        or not isinstance(port, int)
        or isinstance(port, bool)
        or not 1 <= port <= 65535
    ):
        raise TunnelError("Некорректный адрес участника туннеля")
    return Contact(node_id, (host, port))


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _decode_json(payload: bytes) -> dict[str, Any]:
    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TunnelError("Некорректный JSON туннеля") from exc
    if not isinstance(value, dict):
        raise TunnelError("Ожидался JSON-объект туннеля")
    return value


def _hex(data: dict[str, Any], field_name: str, length: int | None) -> bytes:
    value = data.get(field_name)
    if not isinstance(value, str):
        raise TunnelError(f"Поле {field_name} должно быть hex-строкой")
    try:
        result = bytes.fromhex(value)
    except ValueError as exc:
        raise TunnelError(f"Поле {field_name} содержит некорректный hex") from exc
    if length is not None and len(result) != length:
        raise TunnelError(f"Поле {field_name} должно занимать {length} байт")
    return result


def _int(data: dict[str, Any], field_name: str, minimum: int) -> int:
    value = data.get(field_name)
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise TunnelError(f"Поле {field_name} должно быть целым числом не меньше {minimum}")
    return value
