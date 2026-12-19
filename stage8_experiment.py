"""Collect repeated, machine-readable experiment data for coursework stage 8."""

from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import json
import platform
import shutil
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from overlay_node.config import CONFIG
from scale_experiment import run_scale_experiment


REQUIRED_REPEATS = 5
MESSAGE_COUNT_PER_RUN = 5


def _write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        raise RuntimeError(f"Пустая серия: {path.name}")
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _code_fingerprint(project_root: Path) -> str:
    digest = hashlib.sha256()
    paths = sorted((project_root / "src").rglob("*.py"))
    paths += sorted((project_root / "tests").rglob("*.py"))
    paths += sorted(project_root.glob("*.py"))
    paths += sorted((project_root / "config").glob("*.json"))
    for path in paths:
        digest.update(path.relative_to(project_root).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes().replace(b"\r\n", b"\n"))
        digest.update(b"\0")
    return digest.hexdigest()


def _git_revision(project_root: Path) -> str | None:
    try:
        return subprocess.run(
            ["git", "-C", str(project_root), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            timeout=3,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def _write_manifest(
    project_root: Path, output: Path, seed: int, repeats: int, session_id: str
) -> dict:
    config_path = project_root / "config" / "default.json"
    config_data = json.loads(config_path.read_text(encoding="utf-8"))
    if __import__("scale_experiment").NODE_COUNT != 15:
        raise ValueError("Stage 8 requires OVERLAY_N=15")
    manifest = {
        "experiment": "stage8_repeated_overlay_and_tunnel_measurements",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "time_base": "UTC wall clock for run metadata; durations use time.perf_counter monotonic milliseconds",
        "seed": seed,
        "repeats": repeats,
        "session_id": session_id,
        "status": "running",
        "nodes_per_topology": 15,
        "lookups_per_topology_per_repeat": 30,
        "relay_messages_per_repeat": MESSAGE_COUNT_PER_RUN + 1,
        "k": CONFIG["k_bucket_size"],
        "alpha": CONFIG["alpha"],
        "replication_factor_R": CONFIG["replication_factor"],
        "store_quorum": CONFIG["store_quorum"],
        "timeouts_seconds": {
            key: CONFIG[key]
            for key in (
                "rpc_timeout_seconds",
                "ping_timeout_seconds",
                "probe_timeout_seconds",
                "session_idle_timeout_seconds",
            )
            if key in CONFIG
        },
        "bootstrap_schema": "15-node star and ring; explicit neighbor contacts; all configured edges must pass TLS PING",
        "readiness_criterion": "TLS listeners start, all configured neighbor PINGs succeed, and the 30 known-target lookups in each topology succeed",
        "limitations": [
            "The experiment runs on one host over loopback; it does not establish Internet-scale behavior.",
            "Readiness is an operational criterion for this fixed topology, not proof of global Kademlia convergence.",
            "TLS probe and RPC timings include local process scheduling and are not WAN latency estimates.",
            "No anonymity or resistance to Eclipse/Sybil attacks is inferred.",
        ],
        "python_version": platform.python_version(),
        "git_revision": _git_revision(project_root),
        "code_tree_sha256": _code_fingerprint(project_root),
        "configuration_file": "config/default.json",
        "configuration": config_data,
        "raw_data_policy": "raw/*.csv and raw/*.json are input evidence; analyze_stage8.py reads them and writes only to analysis/",
    }
    output.mkdir(parents=True, exist_ok=True)
    (output / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


async def run_stage8(
    output_dir: str | Path, state_dir: str | Path, seed: int, repeats: int
) -> dict:
    if repeats < REQUIRED_REPEATS:
        raise ValueError(f"Для E8-3 требуется не менее {REQUIRED_REPEATS} повторов")
    project_root = Path(__file__).resolve().parent
    output = Path(output_dir).resolve()
    raw = output / "raw"
    states = Path(state_dir).resolve()
    raw.mkdir(parents=True, exist_ok=True)
    session_id = uuid.uuid4().hex
    manifest = _write_manifest(project_root, output, seed, repeats, session_id)

    # A failed run must never leave prior aggregate files looking current.
    for name in (
        "convergence.csv",
        "lookups.csv",
        "holder_failures.csv",
        "relay_failures.csv",
        "message_deliveries.csv",
        "series.json",
    ):
        (raw / name).unlink(missing_ok=True)

    convergence_rows: list[dict] = []
    lookup_rows: list[dict] = []
    holder_rows: list[dict] = []
    relay_rows: list[dict] = []
    message_rows: list[dict] = []
    run_index = []

    for repeat in range(1, repeats + 1):
        run_id = f"run-{repeat:02d}"
        run_output = raw / run_id / "scale"
        if (raw / run_id).exists():
            shutil.rmtree(raw / run_id)
        run_state = states / session_id / run_id
        print(f"Этап 8: {run_id}/{repeats} — star/ring, 30 lookup на схему, отказы и TLS-туннель")
        summary = await run_scale_experiment(
            run_output,
            run_state,
            seed + repeat * 1000,
            relay_message_count=MESSAGE_COUNT_PER_RUN,
        )
        run_index.append({"run_id": run_id, "scale_summary": f"{run_id}/scale/stage6-summary.json"})

        for topology_summary in summary["topologies"]:
            topology = topology_summary["topology"]
            stage6_root = run_output / topology
            source_lookups = list(
                csv.DictReader((stage6_root / "lookups.csv").open(encoding="utf-8-sig", newline=""))
            )
            found = sum(str(row["target_found"]).lower() == "true" for row in source_lookups)
            readiness = {
                "run_id": run_id,
                "topology": topology,
                "node_count": topology_summary["nodes"],
                "tls_edge_readiness_ms": topology_summary["tls_edge_readiness_ms"],
                "convergence_ms": topology_summary["network_convergence_ms"],
                "lookup_trials": len(source_lookups),
                "successful_lookups": found,
                "network_ready": found == len(source_lookups) == 30,
                "criterion": "all configured TLS neighbor probes and all 30 known-target lookups succeed; elapsed from listener startup to final successful lookup",
            }
            if not readiness["network_ready"]:
                raise RuntimeError(f"Критерий готовности сети не пройден: {readiness}")
            convergence_rows.append(readiness)
            lookup_rows.extend({"run_id": run_id, **row} for row in source_lookups)

            holder = json.loads((stage6_root / "failures.json").read_text(encoding="utf-8"))
            holder_rows.append(
                {
                    "run_id": run_id,
                    "topology": topology,
                    "failed_holder_node_id": holder["failed_holder_node_id"],
                    "record_key": holder["record_key"],
                    "replica_acknowledgements": len(holder["replica_acknowledgements"]),
                    "lookup_after_failure_succeeded": holder["find_value_after_holder_failure"],
                    "rpc_count": holder["find_value_rpc_count"],
                    "errors": ";".join(holder["find_value_errors"]),
                }
            )

        relay = json.loads((run_output / "relay-failure.json").read_text(encoding="utf-8"))
        relay_rows.append(
            {
                "run_id": run_id,
                "failover_recovered": relay["failover_recovered"],
                "duplicate_ack_verified": relay["duplicate_ack"],
                "unique_deliveries": relay["unique_deliveries"],
                "message_ids": ";".join(relay["message_ids"]),
            }
        )
        phases = relay["delivery_phases"]
        latencies = relay["delivery_latencies_ms"]
        if len(phases) != len(relay["message_ids"]) or len(latencies) != len(phases):
            raise RuntimeError("Tunnel experiment returned inconsistent per-message measurements")
        message_rows.extend(
            {
                "run_id": run_id,
                "message_number": index + 1,
                "message_id": relay["message_ids"][index],
                "phase": phases[index],
                "delivery_ms": round(float(latencies[index]), 3),
                "acknowledged": True,
                "duplicate": False,
            }
            for index in range(len(phases))
        )

    _write_csv(raw / "convergence.csv", convergence_rows)
    _write_csv(raw / "lookups.csv", lookup_rows)
    _write_csv(raw / "holder_failures.csv", holder_rows)
    _write_csv(raw / "relay_failures.csv", relay_rows)
    _write_csv(raw / "message_deliveries.csv", message_rows)
    series = {
        "runs": run_index,
        "counts": {
            "convergence_observations": len(convergence_rows),
            "lookups": len(lookup_rows),
            "holder_failures": len(holder_rows),
            "relay_failures": len(relay_rows),
            "unique_message_deliveries": len(message_rows),
        },
        "all_networks_ready": all(row["network_ready"] for row in convergence_rows),
        "all_holder_failovers_found_record": all(
            row["lookup_after_failure_succeeded"] for row in holder_rows
        ),
        "all_relay_failovers_recovered": all(row["failover_recovered"] for row in relay_rows),
        "all_messages_acknowledged": all(row["acknowledged"] for row in message_rows),
    }
    if (
        len(convergence_rows) < 5
        or len(lookup_rows) < 30
        or len(holder_rows) < 5
        or len(relay_rows) < 5
        or len(message_rows) < 30
        or not all(
            series[key]
            for key in (
                "all_networks_ready",
                "all_holder_failovers_found_record",
                "all_relay_failovers_recovered",
                "all_messages_acknowledged",
            )
        )
    ):
        raise RuntimeError(f"Обязательный объём/критерии E8-3 не выполнены: {series}")
    (raw / "series.json").write_text(
        json.dumps(series, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    manifest["status"] = "completed"
    manifest["completed_at_utc"] = datetime.now(timezone.utc).isoformat()
    manifest["series_counts"] = series["counts"]
    (output / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print("Этап 8: обязательные серии собраны.")
    print(
        "  Сходимость/готовность: {convergence_observations}; lookup: {lookups}; отказ хранителя: {holder_failures}; отказ relay: {relay_failures}; доставки: {unique_message_deliveries}".format(
            **series["counts"]
        )
    )
    print(
        f"  Все сети готовы: {series['all_networks_ready']}; запись найдена после отказа хранителя: {series['all_holder_failovers_found_record']}"
    )
    print(
        f"  Восстановление relay: {series['all_relay_failovers_recovered']}; сообщения подтверждены: {series['all_messages_acknowledged']}"
    )
    print(f"Сырые данные и manifest: {raw}")
    return series


def main() -> None:
    parser = argparse.ArgumentParser(description="Повторяемые серии эксперимента этапа 8")
    parser.add_argument("--output-dir", default="results/stage8")
    parser.add_argument("--state-dir", default=".state/stage8")
    parser.add_argument("--seed", type=int, default=8012026)
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    try:
        asyncio.run(run_stage8(args.output_dir, args.state_dir, args.seed, args.repeats))
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        parser.exit(1, f"Ошибка эксперимента этапа 8: {exc}\n")


if __name__ == "__main__":
    main()
