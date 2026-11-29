import hashlib
import base64
import json

import pytest

from overlay_node.file_transfer import (
    FileTransferError,
    FileTransferReceiver,
    message_id_for,
    split_file,
)


@pytest.mark.parametrize("size", [0, 1, 63, 64, 65, 129])
def test_file_blocks_reassemble_in_order_independent_way(tmp_path, size):
    data = bytes((index * 31) % 256 for index in range(size))
    receiver = FileTransferReceiver(tmp_path / "received", max_file_size=1024)
    blocks = split_file(data, 64, b"F" * 16)

    receipts = [
        receiver.receive_payload(message_id_for(block), block.to_payload())
        for block in reversed(blocks)
    ]

    completed = [receipt for receipt in receipts if receipt.complete]
    assert len(completed) == 1
    output_path = completed[0].output_path
    assert output_path is not None
    assert output_path.read_bytes() == data
    assert completed[0].file_sha256 == hashlib.sha256(data).hexdigest()


def test_file_block_duplicate_is_idempotent(tmp_path):
    receiver = FileTransferReceiver(tmp_path / "received", max_file_size=1024)
    block = split_file(b"duplicate block", 64, b"D" * 16)[0]
    first = receiver.receive_payload(message_id_for(block), block.to_payload())
    repeated = receiver.receive_payload(message_id_for(block), block.to_payload())

    assert first.complete is True
    assert first.duplicate is False
    assert repeated.complete is True
    assert repeated.duplicate is True


def test_corrupted_block_is_rejected_without_poisoning_transfer(tmp_path):
    receiver = FileTransferReceiver(tmp_path / "received", max_file_size=1024)
    block = split_file(b"integrity check", 64, b"C" * 16)[0]
    document = json.loads(block.to_payload())
    corrupted = bytearray(base64.b64decode(document["data"]))
    corrupted[0] ^= 1
    document["data"] = base64.b64encode(corrupted).decode("ascii")
    raw = json.dumps(document).encode("ascii")

    with pytest.raises(FileTransferError, match="SHA-256 блока"):
        receiver.receive_payload(message_id_for(block), raw)

    receipt = receiver.receive_payload(message_id_for(block), block.to_payload())
    assert receipt.complete is True
    assert receipt.output_path is not None
    assert receipt.output_path.read_bytes() == b"integrity check"


def test_receiver_rejects_oversized_files_and_malformed_block_indices(tmp_path):
    receiver = FileTransferReceiver(tmp_path / "received", max_file_size=8)
    oversized = split_file(b"123456789", 4, b"O" * 16)[0]
    with pytest.raises(FileTransferError, match="превышает лимит"):
        receiver.receive_payload(message_id_for(oversized), oversized.to_payload())

    valid = split_file(b"12345678", 4, b"I" * 16)[0]
    document = json.loads(valid.to_payload())
    document["index"] = 99
    raw = json.dumps(document).encode("ascii")
    with pytest.raises(FileTransferError, match="Индекс блока"):
        receiver.receive_payload(b"M" * 16, raw)
