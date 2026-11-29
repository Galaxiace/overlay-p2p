"""Reproducible file-transfer comparison over the stage-5 TLS tunnel."""

from __future__ import annotations

import argparse
import base64
import asyncio
import csv
import contextlib
import hashlib
import io
import json
import random
import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from overlay_node.config import load_config
from overlay_node.file_transfer import (
    FileTransferError,
    FileTransferReceiver,
    message_id_for,
    split_file,
)
from overlay_node.identity import NodeIdentity
from overlay_node.tunnel import TunnelHistory, TunnelRoute
from overlay_node.tunnel_runtime import TunnelCandidate, TunnelPeerServer, TunnelPool


def _test_corrupt_block(output_dir: Path, chunk_size: int, max_file_size: int) -> dict:
    receiver = FileTransferReceiver(output_dir / "corruption-test", max_file_size)
    source = b"block integrity probe"
    block = split_file(source, chunk_size, transfer_id=b"C" * 16)[0]
    raw = json.loads(block.to_payload().decode("ascii"))
    corrupted = bytearray(base64.b64decode(raw["data"]))
    corrupted[0] ^= 0x01
    raw["data"] = base64.b64encode(corrupted).decode("ascii")
    try:
        receiver.receive_payload(b"M" * 16, json.dumps(raw).encode("ascii"))
    except FileTransferError as exc:
        rejected = True
        reason = str(exc)
    else:
        raise AssertionError("Повреждённый блок не был отклонён")
    corrected = receiver.receive_payload(b"M" * 16, block.to_payload())
    if not corrected.complete or corrected.output_path is None:
        raise AssertionError("Исправленный блок после отказа не был принят")
    if corrected.output_path.read_bytes() != source:
        raise AssertionError("Контрольный файл после исправления не совпадает")
    return {
        "corrupt_block_rejected": rejected,
        "rejection_reason": reason,
        "corrected_block_accepted": True,
        "sha256_after_recovery": hashlib.sha256(corrected.output_path.read_bytes()).hexdigest(),
    }


async def _run_profile(
    config_path: Path,
    state_root: Path,
    output_root: Path,
    seed: int,
) -> dict:
    config = load_config(config_path)
    if not config["file_transfer_enabled"]:
        raise ValueError(f"Профиль {config_path} отключает file_transfer_enabled")
    profile = config_path.stem
    profile_state = state_root / profile
    profile_output = output_root / profile
    profile_output.mkdir(parents=True, exist_ok=True)
    chunk_size = config["file_transfer_chunk_size"]
    max_file_size = config["file_transfer_max_file_bytes"]
    rng = random.Random(seed)
    origin = NodeIdentity.load_or_create(profile_state / "origin")
    participants: list[TunnelPeerServer] = []
    relays: list[TunnelPeerServer] = []
    receiver = FileTransferReceiver(profile_output / "received", max_file_size)
    destination: TunnelPeerServer | None = None
    pool: TunnelPool | None = None
    rows: list[dict[str, object]] = []
    try:
        for index in range(6):
            relay = TunnelPeerServer(
                profile_state / f"relay-{index + 1:02d}",
                "127.0.0.1",
                0,
                label=f"{profile}-Relay-{index + 1:02d}",
            )
            await relay.start()
            relays.append(relay)
            participants.append(relay)
        destination = TunnelPeerServer(
            profile_state / "destination",
            "127.0.0.1",
            0,
            label=f"{profile}-Destination",
            application_handler=receiver.receive_payload,
        )
        await destination.start()
        participants.append(destination)

        candidates = []
        for route_index in range(3):
            route_relays = tuple(relays[route_index * 2 : route_index * 2 + 2])
            route = TunnelRoute(
                tunnel_id=secrets.token_bytes(16),
                origin_node_id=origin.node_id,
                relays=tuple(relay.contact for relay in route_relays),
                destination=destination.contact,
                ttl_seconds=300,
                max_hops=8,
            )
            candidates.append(TunnelCandidate(route, float(route_index + 1)))
        pool = TunnelPool(
            origin,
            destination.tunnel_identity.public_key_bytes,
            destination,
            candidates,
            TunnelHistory(profile_state / "origin" / "tunnel_history.sqlite3"),
        )
        await pool.build()

        sizes = sorted(
            {0, 1, 257, max(1, chunk_size - 1), chunk_size, chunk_size + 1, 2 * chunk_size + 17}
        )
        for file_size in sizes:
            if file_size > max_file_size:
                continue
            data = bytes(rng.randrange(256) for _ in range(file_size))
            transfer_id = secrets.token_bytes(16)
            blocks = split_file(data, chunk_size, transfer_id)
            started = time.perf_counter()
            for block in blocks:
                acknowledgement = await pool.send(block.to_payload(), message_id_for(block))
                if acknowledgement.get("duplicate"):
                    raise AssertionError("Новый блок неожиданно отмечен как повтор")
            elapsed_ms = (time.perf_counter() - started) * 1000
            output_path = receiver.completed.get(transfer_id)
            if output_path is None or output_path.read_bytes() != data:
                raise AssertionError(f"Файл размера {file_size} не собрался побайтно")
            expected_hash = hashlib.sha256(data).hexdigest()
            actual_hash = hashlib.sha256(output_path.read_bytes()).hexdigest()
            if actual_hash != expected_hash:
                raise AssertionError("SHA-256 файла после сборки не совпадает")

            duplicate_ack = await pool.send(blocks[0].to_payload(), message_id_for(blocks[0]))
            if not duplicate_ack.get("duplicate"):
                raise AssertionError("Повтор блока не получил duplicate ACK")
            rows.append(
                {
                    "profile": profile,
                    "chunk_size": chunk_size,
                    "file_size": file_size,
                    "block_count": len(blocks),
                    "acknowledged_blocks": len(blocks),
                    "duplicate_block_ack": bool(duplicate_ack.get("duplicate")),
                    "sha256_ok": actual_hash == expected_hash,
                    "sha256": actual_hash,
                    "duration_ms": round(elapsed_ms, 3),
                    "goodput_bytes_per_second": round(file_size / max(elapsed_ms / 1000, 1e-9), 2),
                }
            )

        corruption = _test_corrupt_block(profile_output, chunk_size, max_file_size)
        with (profile_output / "transfers.csv").open(
            "w", encoding="utf-8-sig", newline=""
        ) as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
        summary = {
            "profile": profile,
            "file_transfer_enabled": config["file_transfer_enabled"],
            "chunk_size": chunk_size,
            "max_file_size": max_file_size,
            "file_count": len(rows),
            "all_hashes_valid": all(bool(row["sha256_ok"]) for row in rows),
            "all_blocks_acknowledged": all(
                row["block_count"] == row["acknowledged_blocks"] for row in rows
            ),
            "duplicate_ack_verified": all(bool(row["duplicate_block_ack"]) for row in rows),
            **corruption,
            "results_csv": str((profile_output / "transfers.csv").as_posix()),
        }
        if not all(
            summary[key]
            for key in (
                "file_transfer_enabled",
                "all_hashes_valid",
                "all_blocks_acknowledged",
                "duplicate_ack_verified",
                "corrupt_block_rejected",
                "corrected_block_accepted",
            )
        ):
            raise AssertionError(f"Не все критерии передачи файлов пройдены: {summary}")
        (profile_output / "summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        return summary
    finally:
        if pool is not None:
            await pool.close()
        for participant in participants:
            await participant.close()


async def run_file_transfer_experiment(
    config_paths: tuple[str | Path, ...],
    state_dir: str | Path,
    output_dir: str | Path,
    seed: int = 7012026,
) -> dict:
    if len(config_paths) != 2:
        raise ValueError("Для сравнения укажите ровно два JSON-профиля")
    output = Path(output_dir)
    state = Path(state_dir)
    output.mkdir(parents=True, exist_ok=True)
    loaded_configs = [load_config(path) for path in config_paths]
    if any(not config["file_transfer_enabled"] for config in loaded_configs):
        raise ValueError("Оба сравнительных профиля должны включать file_transfer_enabled")
    if (
        loaded_configs[0]["file_transfer_chunk_size"]
        == loaded_configs[1]["file_transfer_chunk_size"]
    ):
        raise ValueError("Сравнительные профили должны отличаться размером блока")
    baseline_a = {
        key: value for key, value in loaded_configs[0].items() if key != "file_transfer_chunk_size"
    }
    baseline_b = {
        key: value for key, value in loaded_configs[1].items() if key != "file_transfer_chunk_size"
    }
    if baseline_a != baseline_b:
        raise ValueError("Сравнительные профили должны отличаться только размером блока")
    summaries = []
    for index, config_path in enumerate(config_paths):
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            summary = await _run_profile(Path(config_path), state, output, seed + index)
        profile_log = output / Path(config_path).stem / "network.log"
        profile_log.write_text(captured.getvalue(), encoding="utf-8")
        summaries.append(summary)
    comparison = {
        "experiment": "stage7_file_transfer_chunk_size",
        "seed": seed,
        "variable": "file_transfer_chunk_size",
        "profiles": summaries,
        "all_profiles_passed": all(
            item["all_hashes_valid"]
            and item["all_blocks_acknowledged"]
            and item["duplicate_ack_verified"]
            and item["corrupt_block_rejected"]
            and item["corrected_block_accepted"]
            for item in summaries
        ),
    }
    if not comparison["all_profiles_passed"]:
        raise AssertionError("Сравнительный прогон этапа 7 завершился неуспешно")
    (output / "comparison.json").write_text(
        json.dumps(comparison, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    for item in summaries:
        print(
            f"{item['profile']}: block={item['chunk_size']} bytes; files={item['file_count']}; "
            f"SHA-256=OK; ACK=OK; duplicate=OK; corrupt_block=REJECTED"
        )
    print(f"Этап 7: сравнение завершено. Результаты: {output.resolve()}")
    return comparison


def main() -> None:
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Воспроизводимое испытание передачи файлов этапа 7"
    )
    parser.add_argument("--config", default=str(root / "config" / "file-transfer-4k.json"))
    parser.add_argument("--compare-config", default=str(root / "config" / "file-transfer-16k.json"))
    parser.add_argument("--state-dir", default=".state/stage7")
    parser.add_argument("--output-dir", default="results/stage7")
    parser.add_argument("--seed", type=int, default=7012026)
    args = parser.parse_args()
    asyncio.run(
        run_file_transfer_experiment(
            (args.config, args.compare_config), args.state_dir, args.output_dir, args.seed
        )
    )


if __name__ == "__main__":
    main()
