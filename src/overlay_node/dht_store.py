"""Локальное хранилище NodeRecord с TTL и защитой от отката версии."""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from overlay_node.records import NodeRecord

MAX_PERSISTED_STORE_REQUESTS = 100_000


@dataclass(frozen=True)
class StoreDecision:
    accepted: bool
    highest_sequence: int
    reason: str = ""


@dataclass
class _Entry:
    highest_sequence: int
    record: NodeRecord | None


class DHTStore:
    """Хранилище записей одного узла; `path=None` создаёт память-only store."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else None
        self._entries: dict[str, _Entry] = {}
        self._processed_store_requests: set[tuple[str, str]] = set()
        if self.path is not None and self.path.exists():
            self._load()

    def put(self, record: NodeRecord, now: int | None = None) -> StoreDecision:
        current_time = int(time.time()) if now is None else int(now)
        decision, changed = self._put(record, current_time)
        if changed:
            self._save()
        return decision

    def put_request(
        self,
        record: NodeRecord,
        authenticated_peer_id: bytes,
        request_id: bytes,
        now: int | None = None,
    ) -> StoreDecision:
        """Process one STORE request once, persisting its authenticated ID.

        The request ledger has no time expiry: a duplicate STORE request stays
        rejected after the transport replay window and after process restart.
        When the bounded ledger is full, new STORE requests fail closed.
        """
        if len(authenticated_peer_id) != 32 or len(request_id) != 16:
            raise ValueError("STORE peer NodeID/request_id has invalid length")
        request_key = (authenticated_peer_id.hex(), request_id.hex())
        key = record.dht_key.hex()
        existing = self._entries.get(key)
        highest = existing.highest_sequence if existing else -1
        if request_key in self._processed_store_requests:
            return StoreDecision(False, highest, "повтор STORE request_id")
        if len(self._processed_store_requests) >= MAX_PERSISTED_STORE_REQUESTS:
            return StoreDecision(False, highest, "долговременный журнал STORE заполнен")

        current_time = int(time.time()) if now is None else int(now)
        decision, _changed = self._put(record, current_time)
        self._processed_store_requests.add(request_key)
        self._save()
        return decision

    def _put(self, record: NodeRecord, current_time: int) -> tuple[StoreDecision, bool]:
        record.validate(now=current_time)
        key = record.dht_key.hex()
        existing = self._entries.get(key)
        highest = existing.highest_sequence if existing else -1
        if record.sequence_number < highest:
            return StoreDecision(False, highest, "sequence_number ниже сохранённой версии"), False
        if record.sequence_number == highest:
            if existing and existing.record and existing.record == record:
                return StoreDecision(True, highest, "повторная запись уже сохранена"), False
            return StoreDecision(False, highest, "конфликт записи с тем же sequence_number"), False
        self._entries[key] = _Entry(record.sequence_number, record)
        return StoreDecision(True, record.sequence_number), True

    def get(self, key: bytes, now: int | None = None) -> NodeRecord | None:
        if len(key) != 32:
            raise ValueError("DHT key должен занимать 32 байта")
        current_time = int(time.time()) if now is None else int(now)
        entry = self._entries.get(key.hex())
        if entry is None or entry.record is None:
            return None
        if entry.record.expires_at <= current_time:
            entry.record = None
            self._save()
            return None
        return entry.record

    def highest_sequence(self, key: bytes) -> int | None:
        entry = self._entries.get(key.hex())
        return entry.highest_sequence if entry else None

    def cleanup(self, now: int | None = None) -> int:
        current_time = int(time.time()) if now is None else int(now)
        removed = 0
        for entry in self._entries.values():
            if entry.record is not None and entry.record.expires_at <= current_time:
                entry.record = None
                removed += 1
        if removed:
            self._save()
        return removed

    def _load(self) -> None:
        assert self.path is not None
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            format_version = raw.get("format_version")
            if format_version not in {1, 2} or not isinstance(raw.get("entries"), dict):
                raise ValueError("неподдерживаемый формат файла DHT")
            for key, item in raw["entries"].items():
                sequence = item["highest_sequence"]
                if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 0:
                    raise ValueError("некорректный sequence_number в хранилище")
                record_data = item.get("record")
                record = None
                if record_data is not None:
                    encoded = json.dumps(record_data, sort_keys=True, separators=(",", ":")).encode(
                        "ascii"
                    )
                    record = NodeRecord.from_payload(encoded, now=int(record_data["issued_at"]))
                    if record.dht_key.hex() != key or record.sequence_number != sequence:
                        raise ValueError("несогласованная запись в хранилище")
                    if record.expires_at <= int(time.time()):
                        record = None
                self._entries[key] = _Entry(sequence, record)
            if format_version == 2:
                raw_requests = raw.get("processed_store_requests")
                if not isinstance(raw_requests, list):
                    raise ValueError("некорректный журнал STORE")
                if len(raw_requests) > MAX_PERSISTED_STORE_REQUESTS:
                    raise ValueError("журнал STORE превышает установленный лимит")
                for item in raw_requests:
                    if not isinstance(item, dict):
                        raise ValueError("некорректная запись журнала STORE")
                    peer_id = item.get("peer_node_id")
                    request_id = item.get("request_id")
                    if not isinstance(peer_id, str) or not isinstance(request_id, str):
                        raise ValueError("некорректные идентификаторы журнала STORE")
                    if len(bytes.fromhex(peer_id)) != 32 or len(bytes.fromhex(request_id)) != 16:
                        raise ValueError("неверная длина идентификатора журнала STORE")
                    self._processed_store_requests.add((peer_id, request_id))
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"Не удалось загрузить DHT-хранилище {self.path}: {exc}") from exc

    def _save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        entries = {}
        for key, entry in self._entries.items():
            record_data = (
                json.loads(entry.record.to_payload().decode("ascii")) if entry.record else None
            )
            entries[key] = {"highest_sequence": entry.highest_sequence, "record": record_data}
        document = {
            "format_version": 2,
            "entries": entries,
            "processed_store_requests": [
                {"peer_node_id": peer_id, "request_id": request_id}
                for peer_id, request_id in sorted(self._processed_store_requests)
            ],
        }
        fd, temporary_name = tempfile.mkstemp(prefix=".dht-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
                json.dump(document, stream, sort_keys=True, separators=(",", ":"))
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary_name, self.path)
        finally:
            if os.path.exists(temporary_name):
                os.unlink(temporary_name)
