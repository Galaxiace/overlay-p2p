import asyncio
import csv
import json
from pathlib import Path

import pytest

from file_transfer_experiment import run_file_transfer_experiment


def test_file_transfer_experiment_completes_two_tunnel_profiles(tmp_path):
    async def scenario():
        root = Path(__file__).resolve().parents[1]
        output = tmp_path / "results"
        summary = await run_file_transfer_experiment(
            (
                root / "config" / "file-transfer-4k.json",
                root / "config" / "file-transfer-16k.json",
            ),
            tmp_path / "state",
            output,
            seed=2026,
        )

        assert summary["all_profiles_passed"] is True
        assert len(summary["profiles"]) == 2
        samples = []
        for profile in ("file-transfer-4k", "file-transfer-16k"):
            profile_dir = output / profile
            profile_summary = json.loads((profile_dir / "summary.json").read_text(encoding="utf-8"))
            assert profile_summary["file_count"] == 7
            assert profile_summary["all_hashes_valid"] is True
            assert profile_summary["all_blocks_acknowledged"] is True
            assert profile_summary["duplicate_ack_verified"] is True
            assert profile_summary["corrupt_block_rejected"] is True
            assert profile_summary["corrected_block_accepted"] is True
            assert (profile_dir / "network.log").exists()
            with (profile_dir / "transfers.csv").open(encoding="utf-8-sig", newline="") as stream:
                rows = list(csv.DictReader(stream))
            samples.append([(r["file_size"], r["sha256"]) for r in rows])
            assert len(rows) == 7
            assert all(row["sha256_ok"] == "True" for row in rows)
            assert all(row["duplicate_block_ack"] == "True" for row in rows)

        assert samples[0] == samples[1]

    asyncio.run(scenario())


def test_experiment_rejects_disabled_or_non_comparable_profiles(tmp_path):
    async def scenario():
        root = Path(__file__).resolve().parents[1]
        default_config = root / "config" / "default.json"
        enabled_config = root / "config" / "file-transfer-4k.json"
        with pytest.raises(ValueError, match="должны включать"):
            await run_file_transfer_experiment(
                (default_config, enabled_config), tmp_path / "state-off", tmp_path / "output-off"
            )
        with pytest.raises(ValueError, match="отличаться размером блока"):
            await run_file_transfer_experiment(
                (enabled_config, enabled_config), tmp_path / "state-same", tmp_path / "output-same"
            )

    asyncio.run(scenario())
