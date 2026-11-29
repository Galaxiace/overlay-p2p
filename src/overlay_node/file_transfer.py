"""Bounded, chunked application file transfer over an established tunnel."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class FileTransferError(ValueError):
    """Invalid, oversized, duplicate-conflicting, or corrupted file block."""


def _hex(value: object, label: str, size: int) -> bytes:
    if not isinstance(value, str):
        raise FileTransferError(f"{label} должен быть hex-строкой")
    try:
        decoded = bytes.fromhex(value)
    except ValueError as exc:
        raise FileTransferError(f"{label} содержит некорректный hex") from exc
    if len(decoded) != size:
        raise FileTransferError(f"{label} должен занимать {size} байт")
    return decoded


def _integer(data: dict[str, Any], label: str, minimum: int = 0) -> int:
    value = data.get(label)
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise FileTransferError(f"{label} должен быть целым числом не меньше {minimum}")
    return value


@dataclass(frozen=True)
class FileBlock:
    transfer_id: bytes
    index: int
    block_count: int
    file_size: int
    chunk_size: int
    file_sha256: bytes
    block_sha256: bytes
    data: bytes

    def to_payload(self) -> bytes:
        document = {
            "version": 1,
            "transfer_id": self.transfer_id.hex(),
            "index": self.index,
            "block_count": self.block_count,
            "file_size": self.file_size,
            "chunk_size": self.chunk_size,
            "file_sha256": self.file_sha256.hex(),
            "block_sha256": self.block_sha256.hex(),
            "data": base64.b64encode(self.data).decode("ascii"),
        }
        return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")

    @classmethod
    def from_payload(cls, payload: bytes, max_file_size: int = 10 * 1024 * 1024) -> "FileBlock":
        try:
            raw = json.loads(payload.decode("ascii"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FileTransferError("Блок должен содержать корректный JSON ASCII") from exc
        if (
            not isinstance(raw, dict)
            or not isinstance(raw.get("version"), int)
            or isinstance(raw.get("version"), bool)
            or raw.get("version") != 1
        ):
            raise FileTransferError("Неизвестный формат блока")
        transfer_id = _hex(raw.get("transfer_id"), "transfer_id", 16)
        index = _integer(raw, "index")
        block_count = _integer(raw, "block_count", 1)
        file_size = _integer(raw, "file_size")
        chunk_size = _integer(raw, "chunk_size", 1)
        if file_size > max_file_size:
            raise FileTransferError(f"Файл превышает лимит {max_file_size} байт")
        if chunk_size > 16384:
            raise FileTransferError("Размер блока превышает безопасный предел 16384 байта")
        if index >= block_count:
            raise FileTransferError("Индекс блока выходит за пределы файла")
        expected_count = max(1, math.ceil(file_size / chunk_size))
        if block_count != expected_count:
            raise FileTransferError("Число блоков не соответствует размеру файла")
        if block_count > 65536:
            raise FileTransferError("Число блоков превышает лимит 65536")
        file_digest = _hex(raw.get("file_sha256"), "file_sha256", 32)
        block_digest = _hex(raw.get("block_sha256"), "block_sha256", 32)
        encoded = raw.get("data")
        if not isinstance(encoded, str):
            raise FileTransferError("Поле data должно быть base64-строкой")
        try:
            data = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise FileTransferError("Поле data содержит некорректный base64") from exc
        offset = index * chunk_size
        expected_length = min(chunk_size, max(0, file_size - offset))
        if len(data) != expected_length:
            raise FileTransferError("Длина блока не соответствует его позиции")
        if hashlib.sha256(data).digest() != block_digest:
            raise FileTransferError("SHA-256 блока не совпадает")
        return cls(
            transfer_id,
            index,
            block_count,
            file_size,
            chunk_size,
            file_digest,
            block_digest,
            data,
        )


def split_file(
    data: bytes, chunk_size: int, transfer_id: bytes | None = None
) -> tuple[FileBlock, ...]:
    if not isinstance(data, bytes):
        raise FileTransferError("Данные файла должны быть bytes")
    if chunk_size < 1 or chunk_size > 16384:
        raise FileTransferError("chunk_size должен быть в диапазоне 1–16384")
    if transfer_id is None:
        transfer_id = os.urandom(16)
    if len(transfer_id) != 16:
        raise FileTransferError("transfer_id должен занимать 16 байт")
    block_count = max(1, math.ceil(len(data) / chunk_size))
    file_digest = hashlib.sha256(data).digest()
    blocks = []
    for index in range(block_count):
        chunk = data[index * chunk_size : (index + 1) * chunk_size]
        blocks.append(
            FileBlock(
                transfer_id,
                index,
                block_count,
                len(data),
                chunk_size,
                file_digest,
                hashlib.sha256(chunk).digest(),
                chunk,
            )
        )
    return tuple(blocks)


@dataclass(frozen=True)
class BlockReceipt:
    transfer_id: bytes
    index: int
    duplicate: bool
    complete: bool
    output_path: Path | None = None
    file_sha256: str | None = None


@dataclass
class _IncomingTransfer:
    block_count: int
    file_size: int
    chunk_size: int
    file_sha256: bytes
    chunks: dict[int, bytes] = field(default_factory=dict)


class FileTransferReceiver:
    """Validate blocks, deduplicate indices, assemble and hash-check files."""

    def __init__(self, output_dir: str | Path, max_file_size: int = 10 * 1024 * 1024) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.max_file_size = max_file_size
        if max_file_size < 1:
            raise FileTransferError("max_file_size должен быть положительным")
        self._incoming: dict[bytes, _IncomingTransfer] = {}
        self.completed: dict[bytes, Path] = {}

    def receive_payload(self, _message_id: bytes, payload: bytes) -> BlockReceipt:
        block = FileBlock.from_payload(payload, self.max_file_size)
        if block.transfer_id in self.completed:
            return BlockReceipt(
                block.transfer_id,
                block.index,
                True,
                True,
                self.completed[block.transfer_id],
                block.file_sha256.hex(),
            )
        transfer = self._incoming.get(block.transfer_id)
        descriptor = (block.block_count, block.file_size, block.chunk_size, block.file_sha256)
        if transfer is None:
            transfer = _IncomingTransfer(*descriptor)
            self._incoming[block.transfer_id] = transfer
        elif (
            transfer.block_count,
            transfer.file_size,
            transfer.chunk_size,
            transfer.file_sha256,
        ) != descriptor:
            raise FileTransferError("Метаданные блоков одного файла различаются")

        if block.index in transfer.chunks:
            existing = transfer.chunks[block.index]
            if existing != block.data:
                raise FileTransferError("Повторный индекс блока содержит другие данные")
            return BlockReceipt(block.transfer_id, block.index, True, False)
        transfer.chunks[block.index] = block.data
        if len(transfer.chunks) != transfer.block_count:
            return BlockReceipt(block.transfer_id, block.index, False, False)

        assembled = b"".join(transfer.chunks[index] for index in range(transfer.block_count))
        if len(assembled) != transfer.file_size:
            transfer.chunks.pop(block.index, None)
            raise FileTransferError("Собранный файл имеет неверный размер")
        digest = hashlib.sha256(assembled).digest()
        if digest != transfer.file_sha256:
            transfer.chunks.pop(block.index, None)
            raise FileTransferError("SHA-256 собранного файла не совпадает")
        destination = self.output_dir / f"{block.transfer_id.hex()}.bin"
        descriptor_fd, temporary_name = tempfile.mkstemp(prefix=".incoming-", dir=self.output_dir)
        try:
            with os.fdopen(descriptor_fd, "wb") as stream:
                stream.write(assembled)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary_name, destination)
        finally:
            Path(temporary_name).unlink(missing_ok=True)
        del self._incoming[block.transfer_id]
        self.completed[block.transfer_id] = destination
        return BlockReceipt(block.transfer_id, block.index, False, True, destination, digest.hex())


def message_id_for(block: FileBlock) -> bytes:
    return hashlib.sha256(
        b"overlay-p2p/file-block/v1\x00" + block.transfer_id + block.index.to_bytes(4, "big")
    ).digest()[:16]
