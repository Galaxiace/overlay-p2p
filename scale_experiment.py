"""Reproducible 15-node scale and failure experiment for coursework stage 6."""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import random
import shutil
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from overlay_node.config import CONFIG
from overlay_node.dht import iterative_find_value, replicate_record
from overlay_node.dht_store import DHTStore
from overlay_node.demo import _handle_client
from overlay_node.identity import NodeIdentity
from overlay_node.lookup import iterative_find_node
from overlay_node.records import NodeRecord, node_record_key
from overlay_node.routing import Contact, RoutingTable
from overlay_node.secure_session import PersistentReplayGuard, start_tls_server
from overlay_node.rpc import request_ping
from tunnel_experiment import run_experiment as run_relay_failure_experiment


NODE_COUNT = int(os.getenv("OVERLAY_N", 15))
if NODE_COUNT not in (15, 21):
    raise ValueError("N=15 or 21")
K = 4 if NODE_COUNT == 21 else 3
LOOKUP_COUNT = 30
SCHEMES = ("star", "ring") + (("tree", "multi-seed") if NODE_COUNT == 21 else ())


@dataclass
class Peer:
    index: int
    identity: NodeIdentity
    table: RoutingTable
    store: DHTStore
    server: asyncio.AbstractServer
    address: tuple[str, int]
    state_dir: Path


async def _restart_peer(peer: Peer, scheme: str) -> None:
    """Restart a stopped logical node on its original address and identity."""
    replay_guard = PersistentReplayGuard(peer.state_dir / "replay_requests.sqlite3")

    async def handle(reader, writer):
        local_port = writer.get_extra_info("sockname")[1]
        with (peer.state_dir / "node.log").open("a", encoding="utf-8") as log:
            log.write(f"{time.time():.6f} restarted scheme={scheme} node_index={peer.index}\n")
        await _handle_client(
            reader,
            writer,
            peer.identity,
            peer.table,
            ("127.0.0.1", local_port),
            peer.store,
            verbose=False,
            persistent_replay_guard=replay_guard,
        )

    peer.server = await start_tls_server(handle, peer.address[0], peer.address[1], peer.identity)


def graph(scheme):
    cfg = json.loads((Path(__file__).parent / "config" / f"{scheme}-{NODE_COUNT}.json").read_text())
    edges = cfg["neighbors"]
    if (
        len(edges) != NODE_COUNT
        or cfg["k"] != K
        or any(
            not row or i in row or any(not 0 <= j < NODE_COUNT for j in row)
            for i, row in enumerate(edges)
        )
    ):
        raise ValueError("Invalid topology")
    return edges


def _neighbors(scheme, index):
    return set(graph(scheme)[index])


async def _start_network(root: Path, scheme: str) -> list[Peer]:
    peers: list[Peer] = []
    for index in range(NODE_COUNT):
        state_dir = root / scheme / f"node-{index:02d}"
        state_dir.mkdir(parents=True, exist_ok=True)
        key = "identity_ed25519.key"
        common = root / "identities" / str(index)
        NodeIdentity.load_or_create(common)
        if not (state_dir / key).exists():
            shutil.copy2(common / key, state_dir / key)
        identity = NodeIdentity.load_or_create(state_dir)
        table = RoutingTable(identity.node_id, k=K)
        store = DHTStore(state_dir / "dht_records.json")
        replay_guard = PersistentReplayGuard(state_dir / "replay_requests.sqlite3")

        async def handle(
            reader,
            writer,
            *,
            identity=identity,
            table=table,
            store=store,
            replay_guard=replay_guard,
            state_dir=state_dir,
        ):
            local_port = writer.get_extra_info("sockname")[1]
            log_path = state_dir / "node.log"
            with log_path.open("a", encoding="utf-8") as log:
                log.write(f"{time.time():.6f} connection={writer.get_extra_info('peername')}\n")
            await _handle_client(
                reader,
                writer,
                identity,
                table,
                ("127.0.0.1", local_port),
                store,
                verbose=False,
                persistent_replay_guard=replay_guard,
            )

        server = await start_tls_server(handle, "127.0.0.1", 0, identity)
        address = ("127.0.0.1", int(server.sockets[0].getsockname()[1]))
        (state_dir / "node.log").write_text(
            f"{time.time():.6f} started scheme={scheme} node_index={index} "
            f"node_id={identity.node_id.hex()} address={address[0]}:{address[1]}\n",
            encoding="utf-8",
        )
        peers.append(Peer(index, identity, table, store, server, address, state_dir))

    # Only configured neighbors are inserted. No participant receives a global
    # peer directory; star has one hub and ring has two adjacent contacts/node.
    for peer in peers:
        for neighbor_index in sorted(_neighbors(scheme, peer.index)):
            neighbor = peers[neighbor_index]
            peer.table.add_contact(Contact(neighbor.identity.node_id, neighbor.address))
        with (root / scheme / f"node-{peer.index:02d}" / "node.log").open(
            "a", encoding="utf-8"
        ) as log:
            log.write(
                f"{time.time():.6f} configured_neighbors={','.join(map(str, sorted(_neighbors(scheme, peer.index))))}\n"
            )

    # Probe configured edges over real TLS before the experiment starts.
    for peer in peers:
        for index in sorted(_neighbors(scheme, peer.index)):
            contact = Contact(peers[index].identity.node_id, peers[index].address)
            await request_ping(
                contact.address[0],
                contact.address[1],
                peer.identity,
                expected_node_id=contact.node_id,
            )
    for peer in peers:
        await iterative_find_node(
            peer.identity.node_id, peer.identity, peer.table, listen_port=peer.address[1]
        )
    return peers


def _export_routing(peers: list[Peer], output_dir: Path, scheme: str) -> dict:
    export_dir = output_dir / scheme / "routing"
    contacts = []
    for peer in peers:
        peer.table.export_json(export_dir / f"node-{peer.index:02d}.json")
        contacts.append(peer.table.contact_count)
    underfull = sum(count < NODE_COUNT - 1 for count in contacts)
    report = {
        "scheme": scheme,
        "node_count": NODE_COUNT,
        "k_bucket_size": K,
        "alpha": CONFIG["alpha"],
        "contact_counts": contacts,
        "nodes_below_full_catalog": underfull,
        "fraction_below_full_catalog": underfull / NODE_COUNT,
        "non_degenerate": underfull / NODE_COUNT >= 0.8,
    }
    (output_dir / scheme / "routing-density.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    if not report["non_degenerate"]:
        raise RuntimeError(f"Проверка невырожденности не пройдена для {scheme}: {report}")
    return report


def _write_config(output_dir: Path, scheme: str) -> None:
    (output_dir / scheme).mkdir(parents=True, exist_ok=True)
    config = {
        "name": scheme,
        "neighbors": graph(scheme),
        "launch_order": list(range(NODE_COUNT)),
        "nodes": NODE_COUNT,
        "topology": scheme,
        "k_bucket_size": K,
        "alpha": CONFIG["alpha"],
        "rpc_timeout_seconds": CONFIG["rpc_timeout_seconds"],
        "lookup_max_hops": CONFIG["lookup_max_hops"],
        "readiness": f"{NODE_COUNT} TLS listeners ready; configured edges passed PING",
        "listen_host": "127.0.0.1",
        "listen_ports": "OS-assigned ephemeral TCP ports, persisted in routing exports",
    }
    (output_dir / scheme / "config.json").write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def _select_lookup_case(peers: list[Peer], scheme: str, rng: random.Random):
    initiator_order = list(range(1, NODE_COUNT)) if scheme == "star" else list(range(NODE_COUNT))
    rng.shuffle(initiator_order)
    for source_index in initiator_order:
        source = peers[source_index]
        for bootstrap_index in sorted(_neighbors(scheme, source_index)):
            bootstrap = peers[bootstrap_index]
            bootstrap_contacts = {
                c.node_id for c in bootstrap.table.closest(bootstrap.identity.node_id)
            }
            targets = [
                peer
                for peer in peers
                if peer.index not in {source_index, bootstrap_index}
                and peer.identity.node_id in bootstrap_contacts
                and all(
                    c.node_id != peer.identity.node_id
                    for c in source.table.closest(peer.identity.node_id)
                )
            ]
            if targets:
                return source, bootstrap, rng.choice(targets)
    raise RuntimeError(f"Не удалось подобрать неизвестную цель для {scheme}")


async def _run_lookups(peers: list[Peer], scheme: str, out: Path, seed: int) -> list[dict]:
    rng = random.Random(seed)
    rows: list[dict] = []
    for number in range(1, LOOKUP_COUNT + 1):
        source, bootstrap, target = _select_lookup_case(peers, scheme, rng)
        # The target must be absent from the initiating node before lookup.
        if any(
            c.node_id == target.identity.node_id
            for c in source.table.closest(target.identity.node_id)
        ):
            raise AssertionError("Цель уже известна инициатору до FIND_NODE")
        initial = [c.node_id.hex() for c in source.table.closest(target.identity.node_id)]
        result = await iterative_find_node(
            target_node_id=target.identity.node_id,
            identity=source.identity,
            routing_table=source.table,
            bootstrap_addresses=(bootstrap.address,),
            listen_port=source.address[1],
        )
        if (
            bootstrap.identity.node_id.hex(),
            target.identity.node_id.hex(),
        ) not in result.referrals:
            raise RuntimeError("Missing referral")
        row = {
            "search_number": number,
            "topology": scheme,
            "initiator_index": source.index,
            "initiator_node_id": source.identity.node_id.hex(),
            "initiator_initial_table_size": result.initial_table_size,
            "bootstrap_index": bootstrap.index,
            "bootstrap_node_id": bootstrap.identity.node_id.hex(),
            "target_index": target.index,
            "target_node_id": target.identity.node_id.hex(),
            "target_known_before_lookup": target.identity.node_id.hex() in initial,
            "target_found": result.found is not None,
            "rpc_count": result.rpc_count,
            "iteration_count": len(result.iterations),
            "duration_ms": round(result.duration_ms, 3),
            "queried_node_ids": ";".join(result.queried_node_ids),
            "errors": ";".join(result.errors),
        }
        if result.found is None or result.found.node_id != target.identity.node_id:
            raise RuntimeError(f"Не найден контрольный узел {target.index} в {scheme}: {row}")
        if bootstrap.identity.node_id.hex() not in row["queried_node_ids"]:
            raise RuntimeError("Поиск не прошёл через заданный промежуточный узел")
        if result.rpc_count < 2:
            raise RuntimeError("Контрольный поиск оказался одношаговым")
        rows.append(row)
        (out / scheme / "traces").mkdir(parents=True, exist_ok=True)
        with (out / scheme / "traces" / f"lookup-{number:02d}.json").open(
            "w", encoding="utf-8"
        ) as stream:
            json.dump(
                {
                    **row,
                    "iterations": result.iterations,
                    "initial": initial,
                    "referrals": result.referrals,
                },
                stream,
                ensure_ascii=False,
                indent=2,
            )
    path = out / scheme / "lookups.csv"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return rows


async def _publish_and_check_failures(
    peers: list[Peer], scheme: str, out: Path, state: Path
) -> dict:
    owner = peers[1 if scheme == "star" else 4]
    record = NodeRecord.create(
        owner.identity,
        (owner.address,),
        sequence_number=(owner.store.highest_sequence(node_record_key(owner.identity.node_id)) or 0)
        + 1,
        ttl_seconds=300,
    )
    store_result = await replicate_record(
        record,
        owner.identity,
        owner.table,
        owner.store,
        owner.address,
        bootstrap_addresses=(peers[0].address,) if scheme == "star" else (),
        listen_port=owner.address[1],
    )
    if not store_result.success or len(store_result.acknowledged_node_ids) < 2:
        raise RuntimeError(f"Репликация контрольной записи не удалась: {store_result}")
    holders = [p for p in peers if p.identity.node_id.hex() in store_result.acknowledged_node_ids]
    failed_holder = next(
        (p for p in holders if p.index not in {owner.index, 0}),
        next((p for p in holders if p.index != owner.index), None),
    )
    if failed_holder is None:
        raise RuntimeError("Не найден удалённый хранитель для отказного сценария")
    missing_replicas = [
        holder.identity.node_id.hex()
        for holder in holders
        if holder.store.get(record.dht_key) != record
    ]
    if missing_replicas:
        raise RuntimeError(
            "STORE подтвердил реплики, но запись отсутствует в хранилищах: "
            + ", ".join(missing_replicas)
        )

    if len(holders) != 3:
        raise RuntimeError("Need 3 replicas")
    seed_peer = peers[0]

    async def stop(peer):
        peer.server.close()
        await peer.server.wait_closed()

    def ids(p):
        return [c.node_id.hex() for c in p.table.closest(record.dht_key)]

    async def read(reader):
        result = await iterative_find_value(
            record.dht_key,
            reader.identity,
            reader.table,
            reader.store,
            listen_port=reader.address[1],
        )
        if result.record != record or not result.rpc_count:
            raise RuntimeError(f"Failed remote lookup {result}")
        return result

    # Choose an unknown target advertised by an existing neighbor. No address goes to the reader.
    def case(excluded):
        for src in peers[1:]:
            initial = src.table.closest(record.dht_key)
            for middle in initial:
                if middle.node_id in excluded:
                    continue
                mid = next(p for p in peers if p.identity.node_id == middle.node_id)
                for goal in mid.table.closest(record.dht_key):
                    if (
                        goal.node_id in excluded
                        or goal.node_id == src.identity.node_id
                        or goal.node_id.hex() in ids(src)
                    ):
                        continue
                    for victim in src.table.closest(goal.node_id, 3):
                        if victim.node_id not in excluded and victim.node_id != middle.node_id:
                            return (
                                src,
                                goal.node_id,
                                next(p for p in peers if p.identity.node_id == victim.node_id),
                            )
        raise RuntimeError("No indirect target")

    src, goal, victim = case({seed_peer.identity.node_id})
    before = ids(src)
    await stop(victim)
    candidate_lookup = await iterative_find_node(
        goal, src.identity, src.table, listen_port=src.address[1]
    )
    candidate_failed = victim.identity.node_id.hex() in candidate_lookup.failed_ids
    after = ids(src)
    candidate_evicted = victim.identity.node_id.hex() not in after
    if not (
        candidate_failed
        and candidate_evicted
        and candidate_lookup.found
        and candidate_lookup.found.node_id == goal
    ):
        raise RuntimeError(str(candidate_lookup))
    await _restart_peer(victim, scheme)
    readers = [p for p in peers[1:] if p not in holders]
    await stop(seed_peer)
    src2, target, _ = case({seed_peer.identity.node_id})
    prev = ids(src2)
    seedless_node_lookup = await iterative_find_node(
        target, src2.identity, src2.table, listen_port=src2.address[1]
    )
    if not seedless_node_lookup.found or seedless_node_lookup.found.node_id != target:
        raise RuntimeError("seedless node")
    seedless_value_lookup = await read(readers[0])
    await _restart_peer(seed_peer, scheme)
    await stop(failed_holder)
    initial = ids(readers[1])
    lookup = await read(readers[1])
    failure = {
        "candidate": {
            "initial": before,
            "final": after,
            "victim": victim.identity.node_id.hex(),
            "failed": candidate_lookup.failed_ids,
            "goal": goal.hex(),
            "iterations": candidate_lookup.iterations,
            "referrals": candidate_lookup.referrals,
        },
        "seedless": {
            "initial": prev,
            "goal": target.hex(),
            "iterations": seedless_node_lookup.iterations,
            "value_iterations": seedless_value_lookup.iterations,
        },
        "reader": readers[1].identity.node_id.hex(),
        "reader_initial": initial,
        "reader_iterations": lookup.iterations,
        "retrieved_record": json.loads(lookup.record.to_payload()),
        "topology": scheme,
        "record_key": record.dht_key.hex(),
        "replica_acknowledgements": list(store_result.acknowledged_node_ids),
        "failed_holder_node_id": failed_holder.identity.node_id.hex(),
        "find_value_after_holder_failure": lookup.record is not None,
        "find_value_rpc_count": lookup.rpc_count,
        "find_value_errors": list(lookup.errors),
        "failed_lookup_candidate_detected": candidate_failed,
        "failed_lookup_candidate_evicted": candidate_evicted,
        "seed_node_id": seed_peer.identity.node_id.hex(),
        "seed_stopped": True,
        "seedless_record_node_id": record.node_id.hex(),
        "seedless_record_key": record.dht_key.hex(),
        "find_node_without_seed": seedless_node_lookup.found is not None,
        "find_node_without_seed_rpc_count": seedless_node_lookup.rpc_count,
        "find_value_without_seed": seedless_value_lookup.record is not None,
        "find_value_without_seed_rpc_count": seedless_value_lookup.rpc_count,
        "relay_failure_scenario": "relay-failure.log (automated; also run as E5 regression)",
    }
    (out / scheme / "failures.json").write_text(
        json.dumps(failure, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return failure


async def run_scale_experiment(
    output_dir: str | Path,
    state_dir: str | Path,
    seed: int = 6012026,
    relay_message_count: int = 1,
) -> dict:
    output = Path(output_dir)
    state = Path(state_dir)
    output.mkdir(parents=True, exist_ok=True)
    summaries = []
    for scheme in SCHEMES:
        _write_config(output, scheme)
        convergence_started = time.perf_counter()
        readiness_started = time.perf_counter()
        peers = await _start_network(state, scheme)
        readiness_ms = (time.perf_counter() - readiness_started) * 1000
        try:
            density = _export_routing(peers, output, scheme)
            lookups = await _run_lookups(peers, scheme, output, seed)
            convergence_ms = (time.perf_counter() - convergence_started) * 1000
            failure = await _publish_and_check_failures(peers, scheme, output, state)
            for peer in peers:
                shutil.copy2(
                    peer.state_dir / "node.log", output / scheme / f"node-{peer.index:02d}.log"
                )
            summary = {
                "topology": scheme,
                "nodes": NODE_COUNT,
                "routing_density": density,
                "lookup_count": len(lookups),
                "successful_lookups": sum(row["target_found"] for row in lookups),
                "multi_hop_lookups": sum(int(row["rpc_count"]) >= 2 for row in lookups),
                "average_rpc": round(
                    sum(int(row["rpc_count"]) for row in lookups) / len(lookups), 3
                ),
                "average_iterations": round(
                    sum(int(row["iteration_count"]) for row in lookups) / len(lookups), 3
                ),
                "average_duration_ms": round(
                    sum(float(row["duration_ms"]) for row in lookups) / len(lookups), 3
                ),
                "tls_edge_readiness_ms": round(readiness_ms, 3),
                "network_convergence_ms": round(convergence_ms, 3),
                "failures": failure,
            }
            summaries.append(summary)
            (output / scheme / "summary.json").write_text(
                json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
        finally:
            for peer in peers:
                peer.server.close()
            await asyncio.gather(*(peer.server.wait_closed() for peer in peers))

    # Stage 6 includes the already implemented E5 relay outage and route
    # rebuild as the third automated failure class.
    import contextlib
    import io

    captured = io.StringIO()
    with contextlib.redirect_stdout(captured):
        relay_summary = await run_relay_failure_experiment(
            str(state / "relay-failure"),
            "127.0.0.1",
            9700,
            "STAGE6_RELAY_FAILURE_CHECK",
            relay_message_count,
        )
    (output / "relay-failure.log").write_text(captured.getvalue(), encoding="utf-8")
    (output / "relay-failure.json").write_text(
        json.dumps(relay_summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print("Автоматический отказ ретранслятора: восстановление туннеля подтверждено.")

    top = {
        "seed": seed,
        "nodes_per_topology": NODE_COUNT,
        "lookups_per_topology": LOOKUP_COUNT,
        "topologies": summaries,
    }
    (output / "stage6-summary.json").write_text(
        json.dumps(top, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Этап 6: запущены схемы {', '.join(SCHEMES)}, по {NODE_COUNT} узлов.")
    for summary in summaries:
        print(
            f"{summary['topology']}: FIND_NODE {summary['successful_lookups']}/{LOOKUP_COUNT}; "
            f"многошаговых {summary['multi_hop_lookups']}/{LOOKUP_COUNT}; "
            f"среднее RPC={summary['average_rpc']}; среднее время={summary['average_duration_ms']} мс"
        )
        print(
            f"Невырожденность: {summary['routing_density']['nodes_below_full_catalog']}/{NODE_COUNT} "
            f"узлов имеют меньше {NODE_COUNT - 1} контактов; после отказа хранителя FIND_VALUE найден; "
            f"неработающий lookup-кандидат обнаружен и удалён."
        )
    print(f"Результаты: {output.resolve()}")
    return top


def main() -> None:
    parser = argparse.ArgumentParser(description="Масштабирование и отказные сценарии этапа 6")
    parser.add_argument("--output-dir", default="results/stage6")
    parser.add_argument("--state-dir", default=".state/stage6")
    parser.add_argument("--seed", type=int, default=6012026)
    parser.add_argument("--relay-message-count", type=int, default=1)
    args = parser.parse_args()
    asyncio.run(
        run_scale_experiment(args.output_dir, args.state_dir, args.seed, args.relay_message_count)
    )


if __name__ == "__main__":
    main()
