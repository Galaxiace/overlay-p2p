import asyncio
import csv
import json

from scale_experiment import run_scale_experiment


def test_stage6_runs_two_nondegenerate_topologies_and_failure_scenarios(tmp_path):
    async def scenario():
        output = tmp_path / "results"
        state = tmp_path / "state"
        summary = await run_scale_experiment(output, state, seed=99117)

        assert summary["nodes_per_topology"] == 15
        assert summary["lookups_per_topology"] == 30
        assert {row["topology"] for row in summary["topologies"]} == {"star", "ring"}
        for topology in ("star", "ring"):
            topology_summary = json.loads(
                (output / topology / "summary.json").read_text(encoding="utf-8")
            )
            assert topology_summary["successful_lookups"] == 30
            assert topology_summary["multi_hop_lookups"] == 30
            assert topology_summary["routing_density"]["non_degenerate"] is True

            with (output / topology / "lookups.csv").open(
                encoding="utf-8-sig", newline=""
            ) as stream:
                lookups = list(csv.DictReader(stream))
            assert len(lookups) == 30
            assert all(row["target_known_before_lookup"] == "False" for row in lookups)
            assert all(row["target_found"] == "True" for row in lookups)
            assert all(int(row["rpc_count"]) >= 2 for row in lookups)
            assert all(row["errors"] == "" for row in lookups)

            for trace in (output / topology / "traces").glob("*.json"):
                t = json.loads(trace.read_text(encoding="utf-8"))
                assert t["target_node_id"] not in t["initial"]
                assert [t["bootstrap_node_id"], t["target_node_id"]] in t["referrals"]
                assert t["target_node_id"] in t["iterations"][-1]
            failures = json.loads((output / topology / "failures.json").read_text(encoding="utf-8"))
            c = failures["candidate"]
            assert c["victim"] in c["initial"] and c["victim"] in c["failed"]
            assert c["victim"] not in c["final"] and c["goal"] in c["iterations"][-1]
            z = failures["seedless"]
            assert z["goal"] not in z["initial"] and z["goal"] in z["iterations"][-1]
            assert failures["seed_node_id"] not in sum(z["value_iterations"], [])
            assert set(failures["replica_acknowledgements"]).intersection(
                sum(failures["reader_iterations"], [])
            ) - {failures["failed_holder_node_id"]}
            assert failures["find_value_after_holder_failure"] is True
            assert failures["failed_lookup_candidate_detected"] is True
            assert failures["failed_lookup_candidate_evicted"] is True
            assert failures["find_node_without_seed"] is True
            assert failures["find_value_without_seed"] is True
            assert failures["find_node_without_seed_rpc_count"] >= 1
            assert failures["find_value_without_seed_rpc_count"] >= 1

        relay_log = (output / "relay-failure.log").read_text(encoding="utf-8")
        assert "TUNNEL_DEGRADED" in relay_log
        assert "TUNNEL_REBUILD_OK" in relay_log

    asyncio.run(scenario())
