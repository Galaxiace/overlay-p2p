"""Reproducible 15-node scale and failure experiment for coursework stage 6."""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import random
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


NODE_COUNT = 15
LOOKUP_COUNT = 30
SCHEMES = ("star", "ring")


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


def _neighbors(scheme: str, index: int) -> set[int]:
    if scheme == "star":
        return {0} if index else set(range(1, NODE_COUNT))
    if scheme == "ring":
        return {(index - 1) % NODE_COUNT, (index + 1) % NODE_COUNT}
    raise ValueError(f"Неизвестная схема: {scheme}")


async def _start_network(root: Path, scheme: str) -> list[Peer]:
    peers: list[Peer] = []
    for index in range(NODE_COUNT):
        state_dir = root / scheme / f"node-{index:02d}"
        identity = NodeIdentity.load_or_create(state_dir)
        table = RoutingTable(identity.node_id, k=CONFIG["k_bucket_size"])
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
        for contact in peer.table.closest(peer.identity.node_id):
            await request_ping(
                contact.address[0],
                contact.address[1],
                peer.identity,
                expected_node_id=contact.node_id,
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
        "k_bucket_size": CONFIG["k_bucket_size"],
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
        "nodes": NODE_COUNT,
        "topology": scheme,
        "k_bucket_size": CONFIG["k_bucket_size"],
        "alpha": CONFIG["alpha"],
        "rpc_timeout_seconds": CONFIG["rpc_timeout_seconds"],
        "lookup_max_hops": CONFIG["lookup_max_hops"],
        "readiness": "15 TLS listeners ready; configured edges passed PING",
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
        result = await iterative_find_node(
            target_node_id=target.identity.node_id,
            identity=source.identity,
            routing_table=source.table,
            bootstrap_addresses=(bootstrap.address,),
            listen_port=source.address[1],
        )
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
            "target_known_before_lookup": False,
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
                {**row, "iterations": result.iterations}, stream, ensure_ascii=False, indent=2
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

    requester = peers[2 if scheme == "star" else 6]

    # Add a dead routing candidate and prove the iterative lookup catches and
    # removes it, while another live hop still supplies the target contact.
    broken_identity = NodeIdentity.load_or_create(state / scheme / "failed-candidate")
    dead_contact = Contact(broken_identity.node_id, ("127.0.0.1", 1))
    candidate_table = RoutingTable(requester.identity.node_id, k=CONFIG["k_bucket_size"])
    candidate_table.add_contact(dead_contact)
    if scheme == "star":
        entry_peer = peers[0]
        candidate_target = next(p for p in peers if p.index not in {requester.index, 0})
    else:
        entry_peer = peers[(requester.index + 1) % NODE_COUNT]
        candidate_target = peers[(entry_peer.index + 1) % NODE_COUNT]
    candidate_table.add_contact(Contact(entry_peer.identity.node_id, entry_peer.address))
    candidate_lookup = await iterative_find_node(
        candidate_target.identity.node_id,
        requester.identity,
        candidate_table,
        listen_port=requester.address[1],
    )
    candidate_failed = any("127.0.0.1:1" in item for item in candidate_lookup.errors)
    candidate_evicted = all(
        c.node_id != broken_identity.node_id
        for c in candidate_table.closest(candidate_target.identity.node_id)
    )
    if not candidate_failed or not candidate_evicted:
        raise RuntimeError("Отказ недоступного кандидата не был зарегистрирован и удалён")

    # Converge every participant while the seed is still available, then stop
    # it and prove the joined nodes can still use the overlay.
    if scheme == "star":
        for peer in peers[1:]:
            await iterative_find_node(
                target_node_id=peer.identity.node_id,
                identity=peer.identity,
                routing_table=peer.table,
                bootstrap_addresses=(peers[0].address,),
                listen_port=peer.address[1],
            )
    continuity_requester = peers[2 if scheme == "star" else 6]
    seed_peer = peers[0]
    seedless_contacts = [
        contact
        for contact in continuity_requester.table.closest(continuity_requester.identity.node_id)
        if contact.node_id
        not in {continuity_requester.identity.node_id, seed_peer.identity.node_id}
        and any(peer.identity.node_id == contact.node_id for peer in peers)
    ]
    if not seedless_contacts:
        raise RuntimeError("До отключения seed у узла не появилось альтернативных контактов")
    seedless_contact = seedless_contacts[0]
    seedless_peer = next(
        peer for peer in peers if peer.identity.node_id == seedless_contact.node_id
    )
    seedless_record = NodeRecord.create(
        seedless_peer.identity,
        (seedless_peer.address,),
        sequence_number=(
            seedless_peer.store.highest_sequence(node_record_key(seedless_peer.identity.node_id))
            or 0
        )
        + 1,
        ttl_seconds=300,
    )
    if not seedless_peer.store.put(seedless_record).accepted:
        raise RuntimeError("Не удалось подготовить NodeRecord на подключённом узле")
    seedless_table = RoutingTable(continuity_requester.identity.node_id, k=CONFIG["k_bucket_size"])
    seedless_table.add_contact(seedless_contact)
    seed_peer.server.close()
    await seed_peer.server.wait_closed()
    seedless_node_lookup = await iterative_find_node(
        seedless_peer.identity.node_id,
        continuity_requester.identity,
        seedless_table,
        bootstrap_addresses=(),
        listen_port=continuity_requester.address[1],
    )
    if seedless_node_lookup.found is None:
        raise RuntimeError(f"FIND_NODE после отключения seed не удался: {seedless_node_lookup}")
    seedless_value_lookup = await iterative_find_value(
        seedless_record.dht_key,
        continuity_requester.identity,
        seedless_table,
        DHTStore(),
        bootstrap_addresses=(),
        listen_port=continuity_requester.address[1],
    )
    if seedless_value_lookup.record is None:
        raise RuntimeError(f"FIND_VALUE после отключения seed не удался: {seedless_value_lookup}")
    if seedless_value_lookup.record.node_id != seedless_peer.identity.node_id:
        raise RuntimeError("После отключения seed найден неверный NodeRecord")

    # Restore seed to isolate the independent storage-holder failure from the
    # seed outage. A second failed ring node must not split the overlay test.
    await _restart_peer(seed_peer, scheme)
    failed_holder.server.close()
    await failed_holder.server.wait_closed()
    # The experiment controller has the STORE acknowledgements. Seed the
    # requester with those replica contacts so this test isolates replica
    # survival from an unrelated routing-table discovery miss.
    failure_lookup_table = RoutingTable(requester.identity.node_id, k=CONFIG["k_bucket_size"])
    for holder in holders:
        if holder.index != requester.index:
            failure_lookup_table.add_contact(Contact(holder.identity.node_id, holder.address))
    expected_live_holders = {
        holder.identity.node_id
        for holder in holders
        if holder.index != failed_holder.index and holder.index != requester.index
    }
    discovered_live_holders = {
        contact.node_id for contact in failure_lookup_table.closest(record.dht_key)
    }
    if not expected_live_holders.issubset(discovered_live_holders):
        raise RuntimeError("Не все подтверждённые живые реплики попали в shortlist FIND_VALUE")
    lookup = await iterative_find_value(
        record.dht_key,
        requester.identity,
        failure_lookup_table,
        DHTStore(),
        bootstrap_addresses=(peers[0].address,) if scheme == "star" else (),
        listen_port=requester.address[1],
    )
    if lookup.record is None or lookup.record.node_id != owner.identity.node_id:
        raise RuntimeError(f"FIND_VALUE после отказа хранителя не удался: {lookup}")

    failure = {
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
        "seedless_record_node_id": seedless_peer.identity.node_id.hex(),
        "seedless_record_key": seedless_record.dht_key.hex(),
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
            lookups = await _run_lookups(
                peers, scheme, output, seed + (0 if scheme == "star" else 1)
            )
            convergence_ms = (time.perf_counter() - convergence_started) * 1000
            failure = await _publish_and_check_failures(peers, scheme, output, state)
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
    print(f"Этап 6: запущены схемы star и ring, по {NODE_COUNT} узлов.")
    for summary in summaries:
        print(
            f"{summary['topology']}: FIND_NODE {summary['successful_lookups']}/{LOOKUP_COUNT}; "
            f"многошаговых {summary['multi_hop_lookups']}/{LOOKUP_COUNT}; "
            f"среднее RPC={summary['average_rpc']}; среднее время={summary['average_duration_ms']} мс"
        )
        print(
            f"Невырожденность: {summary['routing_density']['nodes_below_full_catalog']}/15 "
            f"узлов имеют меньше 14 контактов; после отказа хранителя FIND_VALUE найден; "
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
