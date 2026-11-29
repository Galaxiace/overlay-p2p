import json

import pytest

from overlay_node.config import ConfigError, load_config


def test_default_config_has_current_protocol_and_dht_parameters():
    config = load_config()
    assert config["protocol_version"] == 1
    assert config["k_bucket_size"] == 3
    assert config["alpha"] == 3
    assert config["replication_factor"] == 3
    assert config["store_quorum"] == 2
    assert config["session_idle_timeout_seconds"] == 60
    assert config["max_rpc_requests_per_connection_per_second"] == 100


def test_pilot_config_is_loadable_as_an_independent_runtime_profile():
    from pathlib import Path

    pilot_path = Path(__file__).resolve().parents[1] / "config" / "pilot.json"
    config = load_config(pilot_path)

    assert config["protocol_version"] == 1
    assert config["k_bucket_size"] == 3
    assert config["alpha"] == 3
    assert config["replication_factor"] == 3
    assert config["store_quorum"] == 2
    assert config["session_idle_timeout_seconds"] == 60
    assert config["max_rpc_requests_per_connection_per_second"] == 100


def test_config_rejects_inconsistent_quorum(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"replication_factor": 2, "store_quorum": 3}), encoding="utf-8")
    with pytest.raises(ConfigError, match="store_quorum"):
        load_config(path)


def test_file_transfer_is_disabled_by_default_and_has_valid_comparison_profiles():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    assert load_config()["file_transfer_enabled"] is False
    small = load_config(root / "config" / "file-transfer-4k.json")
    large = load_config(root / "config" / "file-transfer-16k.json")
    assert small["file_transfer_enabled"] is True
    assert large["file_transfer_enabled"] is True
    assert small["file_transfer_chunk_size"] == 4096
    assert large["file_transfer_chunk_size"] == 16384


@pytest.mark.parametrize(
    "override",
    [
        {"file_transfer_enabled": "true"},
        {"file_transfer_chunk_size": 0},
        {"file_transfer_chunk_size": 16385},
        {"file_transfer_max_file_bytes": 10485761},
    ],
)
def test_config_rejects_invalid_file_transfer_options(tmp_path, override):
    path = tmp_path / "file-transfer.json"
    path.write_text(json.dumps(override), encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path)
