import csv
import json
from pathlib import Path

import pytest

from analyze_stage8 import _bootstrap_cluster_mean_ci, _p95, analyze
from stage8_experiment import _code_fingerprint, run_stage8


def _csv(path: Path, rows: list[dict[str, object]]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def test_p95_only_for_at_least_twenty_observations_and_no_p99():
    assert _p95([float(value) for value in range(19)]) is None
    assert _p95([float(value) for value in range(20)]) == 18


def test_cluster_bootstrap_uses_repeated_runs_as_units():
    mean_value, low, high, run_count = _bootstrap_cluster_mean_ci(
        {"run-1": [10, 20, 30], "run-2": [30, 40, 50], "run-3": [50, 60, 70]},
        seed=123,
    )
    assert mean_value == 40
    assert low <= mean_value <= high
    assert run_count == 3


def test_analysis_reads_raw_data_and_writes_derived_artifacts(tmp_path):
    raw = tmp_path / "raw"
    output = tmp_path / "analysis"
    raw.mkdir()
    project_root = Path(__file__).resolve().parents[1]
    repeats = 5
    rows = {
        name: []
        for name in (
            "convergence.csv",
            "lookups.csv",
            "holder_failures.csv",
            "relay_failures.csv",
            "message_deliveries.csv",
        )
    }
    for repeat in range(1, repeats + 1):
        run_id = f"run-{repeat:02d}"
        for topology in ("star", "ring"):
            rows["convergence.csv"].append(
                {
                    "run_id": run_id,
                    "topology": topology,
                    "convergence_ms": "10",
                    "tls_edge_readiness_ms": "3",
                    "network_ready": "True",
                }
            )
            rows["holder_failures.csv"].append(
                {
                    "run_id": run_id,
                    "topology": topology,
                    "rpc_count": "2",
                    "lookup_after_failure_succeeded": "True",
                }
            )
            for number in range(30):
                rows["lookups.csv"].append(
                    {
                        "run_id": run_id,
                        "topology": topology,
                        "duration_ms": str(2 + number / 10),
                        "rpc_count": "2",
                        "iteration_count": "2",
                        "target_found": "True",
                    }
                )
        rows["relay_failures.csv"].append(
            {
                "run_id": run_id,
                "failover_recovered": "True",
            }
        )
        for number in range(6):
            rows["message_deliveries.csv"].append(
                {
                    "run_id": run_id,
                    "delivery_ms": str(5 + number),
                    "acknowledged": "True",
                    "phase": "after_failover" if number == 5 else "before_failure",
                }
            )
    expected = {
        "convergence_observations": 10,
        "lookups": 300,
        "holder_failures": 10,
        "relay_failures": 5,
        "unique_message_deliveries": 30,
    }
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "experiment": "stage8_repeated_overlay_and_tunnel_measurements",
                "status": "completed",
                "repeats": repeats,
                "code_tree_sha256": _code_fingerprint(project_root),
                "series_counts": expected,
            }
        ),
        encoding="utf-8",
    )
    (raw / "series.json").write_text(
        json.dumps(
            {
                "counts": expected,
                "all_networks_ready": True,
                "all_holder_failovers_found_record": True,
                "all_relay_failovers_recovered": True,
                "all_messages_acknowledged": True,
            }
        ),
        encoding="utf-8",
    )
    for filename, content in rows.items():
        _csv(raw / filename, content)
    before = {path.name: path.read_bytes() for path in raw.iterdir()}
    result = analyze(raw, output)
    assert result["raw_counts"]["lookups"] == 300
    assert (output / "statistics.csv").is_file()
    assert (output / "lookup_topology_ci.svg").is_file()
    assert (output / "results_interpretation.md").is_file()
    assert before == {path.name: path.read_bytes() for path in raw.iterdir()}


def test_analysis_rejects_failed_or_stale_stage8_run(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "experiment": "stage8_repeated_overlay_and_tunnel_measurements",
                "status": "running",
                "repeats": 5,
                "code_tree_sha256": "stale",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="не завершена"):
        analyze(raw, tmp_path / "analysis")


def test_stage8_requires_five_repeats_without_starting_network(tmp_path):
    with pytest.raises(ValueError, match="не менее 5"):
        import asyncio

        asyncio.run(run_stage8(tmp_path / "out", tmp_path / "state", seed=1, repeats=4))
