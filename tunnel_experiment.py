"""Run a reproducible local multi-relay demonstration for coursework stage 5."""

from __future__ import annotations

import argparse
import asyncio
import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from overlay_node.identity import NodeIdentity
from overlay_node.tunnel import TunnelError, TunnelHistory, TunnelRoute
from overlay_node.tunnel_runtime import (
    TunnelCandidate,
    TunnelPeerServer,
    TunnelPool,
    send_tunnel_rpc,
)


async def run_experiment(
    state_dir: str, host: str, base_port: int, message: str, message_count: int = 1
) -> dict:
    if message_count < 1:
        raise ValueError("message_count должен быть не меньше 1")
    root = Path(state_dir)
    origin = NodeIdentity.load_or_create(root / "origin")
    participants: list[TunnelPeerServer] = []
    relay_nodes: list[TunnelPeerServer] = []
    destination: TunnelPeerServer | None = None
    pool: TunnelPool | None = None
    try:
        # Four disjoint routes give a three-tunnel pool and one replacement.
        for index in range(12):
            relay = TunnelPeerServer(
                root / f"relay-{index + 1:02d}",
                host,
                0 if base_port == 0 else base_port + index,
                label=f"Relay-{index + 1:02d}",
            )
            await relay.start()
            relay_nodes.append(relay)
            participants.append(relay)
        destination = TunnelPeerServer(
            root / "destination", host, 0 if base_port == 0 else base_port + 12, label="Destination"
        )
        await destination.start()
        participants.append(destination)

        print(f"Origin NodeID: {origin.node_id.hex()}")
        print(f"Destination NodeID: {destination.identity.node_id.hex()}")
        print(
            f"Destination X25519 public key: {destination.tunnel_identity.public_key_bytes.hex()}"
        )
        if base_port:
            print(f"Tunnel listeners: {base_port}-{base_port + 12}")

        routes: list[TunnelRoute] = []
        for group in range(4):
            relays = tuple(relay_nodes[group * 3 : group * 3 + 3])
            routes.append(
                TunnelRoute(
                    tunnel_id=secrets.token_bytes(16),
                    origin_node_id=origin.node_id,
                    relays=tuple(relay.contact for relay in relays),
                    destination=destination.contact,
                    ttl_seconds=300,
                    max_hops=8,
                )
            )

        # A deliberately invalid candidate demonstrates the rejection rule.
        try:
            TunnelRoute(
                tunnel_id=secrets.token_bytes(16),
                origin_node_id=origin.node_id,
                relays=(routes[0].relays[0], routes[0].relays[0]),
                destination=destination.contact,
                ttl_seconds=300,
                max_hops=8,
            )
        except TunnelError as exc:
            print(f"Кандидат отклонён селектором: {exc}")

        scored: list[tuple[TunnelRoute, float]] = []
        for route in routes:
            measurements = []
            for relay in route.relays:
                started = time.perf_counter()
                await send_tunnel_rpc(
                    relay.address[0], relay.address[1], origin, 1, b"probe", relay.node_id
                )
                measurements.append((time.perf_counter() - started) * 1000)
            score = sum(measurements) / len(measurements)
            scored.append((route, score))
            print(
                f"Кандидат tunnel={route.tunnel_id.hex()} relays=3 "
                f"mean_probe_ms={score:.3f} accepted=yes"
            )

        scored.sort(key=lambda item: (item[1], item[0].tunnel_id))
        print("Решение выбора: сначала ниже средняя TLS probe-задержка; при равенстве — tunnel_id.")
        selected = scored[:3]
        standby = scored[3:]
        for position, (route, score) in enumerate(selected, 1):
            print(f"Выбран маршрут #{position}: {route.tunnel_id.hex()} score_ms={score:.3f}")
        print(f"Резерв для автоматического восстановления: {standby[0][0].tunnel_id.hex()}")

        pool = TunnelPool(
            origin=origin,
            destination_public_key=destination.tunnel_identity.public_key_bytes,
            destination=destination,
            candidates=[TunnelCandidate(route, score) for route, score in selected],
            standby_candidates=[TunnelCandidate(route, score) for route, score in standby],
            history=TunnelHistory(root / "origin" / "tunnel_history.sqlite3"),
        )
        await pool.build()

        message_id = secrets.token_bytes(16)
        encoded_message = message.encode("utf-8")
        print(
            f"Отправка контрольного сообщения: message_id={message_id.hex()}, bytes={len(encoded_message)}"
        )
        delivery_latencies_ms = []
        delivery_started = time.perf_counter()
        first_ack = await pool.send(encoded_message, message_id)
        delivery_latencies_ms.append((time.perf_counter() - delivery_started) * 1000)
        if first_ack.get("duplicate"):
            raise RuntimeError("Первое сообщение неожиданно отмечено как повтор")
        duplicate_ack = await pool.send(encoded_message, message_id)
        if not duplicate_ack.get("duplicate"):
            raise RuntimeError("Повтор message_id не был дедуплицирован")
        print("Дедупликация проверена: первый запрос доставлен, повтор получил duplicate ACK.")
        delivered_ids = [message_id.hex()]
        for message_index in range(2, message_count + 1):
            next_id = secrets.token_bytes(16)
            next_payload = f"{message} #{message_index}".encode("utf-8")
            delivery_started = time.perf_counter()
            ack = await pool.send(next_payload, next_id)
            if ack.get("duplicate"):
                raise RuntimeError("Новое сообщение неожиданно отмечено как повтор")
            delivery_latencies_ms.append((time.perf_counter() - delivery_started) * 1000)
            delivered_ids.append(next_id.hex())

        failed_route = pool.active_candidate.route
        failed_relay = next(
            relay
            for relay in relay_nodes
            if relay.identity.node_id == failed_route.relays[0].node_id
        )
        print(
            f"Инъекция отказа: останавливаю relay {failed_relay.identity.node_id.hex()} "
            f"на порту {failed_relay.port}."
        )
        await failed_relay.close()

        recovered_message_id = secrets.token_bytes(16)
        recovery_started = time.perf_counter()
        recovered_ack = await pool.send(
            (message + " после восстановления").encode("utf-8"),
            recovered_message_id,
        )
        if recovered_ack.get("duplicate"):
            raise RuntimeError("Новое сообщение неожиданно отмечено как повтор")
        delivery_latencies_ms.append((time.perf_counter() - recovery_started) * 1000)
        delivered_ids.append(recovered_message_id.hex())
        active_count = sum(
            candidate.lifecycle.state.value == "ACTIVE" for candidate in pool.candidates
        )
        print(f"После восстановления подготовлено активных туннелей: {active_count}")
        if active_count < 3:
            raise RuntimeError("После восстановления в пуле осталось меньше трёх активных туннелей")
        print("Этап 5: демонстрация завершена успешно.")
        return {
            "unique_messages_before_failure": message_count,
            "unique_messages_after_failure": 1,
            "unique_deliveries": len(delivered_ids),
            "duplicate_ack": bool(duplicate_ack.get("duplicate")),
            "failover_recovered": True,
            "message_ids": delivered_ids,
            "delivery_latencies_ms": delivery_latencies_ms,
            "delivery_phases": ["before_failure"] * message_count + ["after_failover"],
        }
    finally:
        if pool is not None:
            await pool.close()
        for participant in participants:
            await participant.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Локальная проверка туннеля этапа 5")
    parser.add_argument("--state-dir", default=".state/stage5", help="каталог ключей и истории")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--base-port", type=int, default=9500)
    parser.add_argument(
        "--message",
        default="STAGE5_SECRET_CHECK_20261129",
        help="контрольная строка: она шифруется до отправки в туннель",
    )
    parser.add_argument(
        "--message-count", type=int, default=1, help="число уникальных сообщений до отказа"
    )
    args = parser.parse_args()
    if not 1 <= args.base_port <= 65535 - 12:
        parser.error("--base-port должен быть в диапазоне 1–65523")
    asyncio.run(
        run_experiment(args.state_dir, args.host, args.base_port, args.message, args.message_count)
    )


if __name__ == "__main__":
    main()
