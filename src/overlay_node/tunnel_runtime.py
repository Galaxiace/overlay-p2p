"""TLS transport, relay forwarding, and failover pool for stage 5 tunnels."""

from __future__ import annotations

import asyncio
import json
import secrets
import hashlib
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from overlay_node.identity import NodeIdentity, verify_node_id, verify_signature
from overlay_node.file_transfer import FileTransferReceiver
from overlay_node.secure_session import (
    PersistentReplayGuard,
    ReplayGuard,
    new_session_id,
    open_tls_connection,
    peer_node_id,
    read_secure_frame,
    start_tls_server,
    write_secure_frame,
)
from overlay_node.transport.frame import Frame, PROTOCOL_VERSION
from overlay_node.tunnel import (
    TUNNEL_BUILD_REQUEST,
    TUNNEL_BUILD_RESPONSE,
    TUNNEL_CLOSE_REQUEST,
    TUNNEL_CLOSE_RESPONSE,
    TUNNEL_DATA_REQUEST,
    TUNNEL_DATA_RESPONSE,
    EncryptedTunnelMessage,
    TunnelError,
    TunnelHistory,
    TunnelIdentity,
    TunnelInbox,
    TunnelLifecycle,
    TunnelRoute,
    TunnelState,
    open_message,
    seal_message,
)


def _encode(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _decode(data: bytes) -> dict[str, Any]:
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TunnelError("Некорректный JSON tunnel RPC") from exc
    if not isinstance(value, dict):
        raise TunnelError("Tunnel RPC должен быть JSON-объектом")
    return value


def ack_body(message, duplicate):
    return {
        "source": message.source_node_id.hex(),
        "destination_node_id": message.destination_node_id.hex(),
        "message_id": message.message_id.hex(),
        "tunnel": message.tunnel_id.hex(),
        "request": hashlib.sha256(message.signed_bytes()).hexdigest(),
        "duplicate": duplicate,
        "delivered": True,
    }


def sign_ack(identity, message, duplicate):
    body = ack_body(message, duplicate)
    return _encode(
        {
            "body": body,
            "key": identity.public_key_bytes.hex(),
            "signature": identity.sign(b"overlay-ack-v1:" + _encode(body)).hex(),
        }
    )


def check_ack(payload, message):
    ack = _decode(payload)
    try:
        key = bytes.fromhex(ack["key"])
        body = ack["body"]
        sig = bytes.fromhex(ack["signature"])
        if (
            type(body["duplicate"]) is not bool
            or _encode(body) != _encode(ack_body(message, body["duplicate"]))
            or not verify_node_id(key, message.destination_node_id)
            or not verify_signature(key, b"overlay-ack-v1:" + _encode(body), sig)
        ):
            raise TunnelError("ACK не подтверждён получателем")
        return body
    except (KeyError, TypeError, ValueError) as exc:
        raise TunnelError("Недействительный ACK") from exc


class TunnelPeerServer:
    """Single node listener that accepts tunnel build, data, and close RPCs."""

    def __init__(
        self,
        state_dir: str | Path,
        host: str,
        port: int,
        label: str = "узел",
        application_handler: FileTransferReceiver | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.identity = NodeIdentity.load_or_create(self.state_dir)
        self.tunnel_identity = TunnelIdentity.load_or_create(self.state_dir)
        self.inbox = TunnelInbox(self.state_dir / "tunnel_inbox.sqlite3")
        self.replay_guard = ReplayGuard()
        self.persistent_replay_guard = PersistentReplayGuard(
            self.state_dir / "replay_requests.sqlite3"
        )
        self.host = host
        self.requested_port = port
        self.port = port
        self.label = label
        self.application_handler = application_handler
        if application_handler is not None:
            application_handler.bind(self.inbox.path)
        self.routes: dict[bytes, TunnelRoute] = {}
        self.server = None

    async def start(self) -> "TunnelPeerServer":
        self.server = await start_tls_server(
            self._handle, self.host, self.requested_port, self.identity
        )
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    @property
    def contact(self):
        from overlay_node.routing import Contact

        return Contact(self.identity.node_id, (self.host, self.port))

    async def close(self) -> None:
        if self.server is None:
            return
        self.server.close()
        await self.server.wait_closed()
        self.server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        try:
            authenticated_id = peer_node_id(writer)
            envelope = await read_secure_frame(
                reader,
                authenticated_id,
                self.replay_guard,
                timeout=10,
                persistent_replay_guard=self.persistent_replay_guard,
            )
            request = envelope.frame
            response_type: int
            if request.message_type == 1:
                response_type = 2
                response_payload = b"tunnel-probe"
            elif request.message_type == TUNNEL_BUILD_REQUEST:
                route = TunnelRoute.from_payload(request.payload)
                if authenticated_id != route.origin_node_id:
                    raise TunnelError("BUILD sender не совпадает с origin NodeID маршрута")
                own_index = next(
                    (
                        index
                        for index, relay in enumerate(route.relays)
                        if relay.node_id == self.identity.node_id
                    ),
                    None,
                )
                is_destination = route.destination.node_id == self.identity.node_id
                if own_index is None and not is_destination:
                    raise TunnelError("Узел не входит в построенный маршрут")
                route.validate()
                self.routes[route.tunnel_id] = route
                role = (
                    "destination"
                    if is_destination
                    else f"relay-{own_index + 1}/{len(route.relays)}"
                )
                print(
                    f"BUILD_ACK {self.label} {self.identity.node_id.hex()[:12]} tunnel={route.tunnel_id.hex()} role={role}"
                )
                response_type = TUNNEL_BUILD_RESPONSE
                response_payload = _encode(
                    {
                        "accepted": True,
                        "node_id": self.identity.node_id.hex(),
                        "state": TunnelState.ACTIVE.value,
                    }
                )
            elif request.message_type == TUNNEL_DATA_REQUEST:
                message = EncryptedTunnelMessage.from_payload(request.payload)
                route = self.routes.get(message.tunnel_id)
                if route is None:
                    raise TunnelError("Туннель не построен на этом узле")
                route.validate()
                if message.expires_at <= int(time.time()):
                    raise TunnelError("Срок действия сообщения истёк")
                if message.max_hops != route.max_hops:
                    raise TunnelError("max_hops сообщения не совпадает с маршрутом")
                if route.destination.node_id == self.identity.node_id:
                    if message.destination_node_id != self.identity.node_id:
                        raise TunnelError("Сообщение адресовано другому получателю")
                    if message.hop_index != len(route.relays):
                        raise TunnelError("Сообщение пришло в назначение с неверным hop_index")
                    if message.source_node_id != route.origin_node_id:
                        raise TunnelError("Источник сообщения не совпадает с origin маршрута")
                    if authenticated_id != route.relays[-1].node_id:
                        raise TunnelError("Сообщение получено не от последнего ретранслятора")
                    plaintext = open_message(self.identity, self.tunnel_identity, message)
                    is_new = self.inbox.accept(message, plaintext, self.application_handler)
                    if is_new:
                        print(
                            f"DELIVER endpoint={self.identity.node_id.hex()[:12]} "
                            f"message_id={message.message_id.hex()} bytes={len(plaintext)}"
                        )
                    else:
                        print(
                            f"DEDUP endpoint message_id={message.message_id.hex()} — повтор не обработан"
                        )
                    response_payload = sign_ack(self.identity, message, not is_new)
                else:
                    index = message.hop_index
                    if (
                        index >= len(route.relays)
                        or route.relays[index].node_id != self.identity.node_id
                    ):
                        raise TunnelError("Пакет пришёл не на ожидаемый relay hop")
                    expected_sender = (
                        route.origin_node_id if index == 0 else route.relays[index - 1].node_id
                    )
                    if authenticated_id != expected_sender:
                        raise TunnelError("Источник tunnel-data не соответствует предыдущему хопу")
                    next_hop = (
                        route.relays[index + 1]
                        if index + 1 < len(route.relays)
                        else route.destination
                    )
                    forwarded = message.with_hop_index(index + 1)
                    print(
                        f"RELAY {index + 1}/{len(route.relays)} tunnel={route.tunnel_id.hex()} "
                        f"ciphertext_bytes={len(message.ciphertext)} next={next_hop.address[0]}:{next_hop.address[1]}"
                    )
                    reply = await send_tunnel_rpc(
                        next_hop.address[0],
                        next_hop.address[1],
                        self.identity,
                        TUNNEL_DATA_REQUEST,
                        forwarded.to_payload(),
                        next_hop.node_id,
                    )
                    if reply.message_type != TUNNEL_DATA_RESPONSE:
                        raise TunnelError("Следующий узел не подтвердил доставку")
                    response_payload = reply.payload
                response_type = TUNNEL_DATA_RESPONSE
            elif request.message_type == TUNNEL_CLOSE_REQUEST:
                data = _decode(request.payload)
                tunnel_id = bytes.fromhex(data.get("tunnel_id", ""))
                route = self.routes.get(tunnel_id)
                if route is not None and authenticated_id != route.origin_node_id:
                    raise TunnelError("Закрыть туннель может только его origin")
                existed = self.routes.pop(tunnel_id, None) is not None
                response_type = TUNNEL_CLOSE_RESPONSE
                response_payload = _encode({"closed": True, "existed": existed})
            else:
                raise TunnelError("Неизвестный tunnel RPC type")

            await write_secure_frame(
                writer,
                Frame(PROTOCOL_VERSION, response_type, 0, request.request_id, response_payload),
                envelope.session_id,
                envelope.counter + 1,
            )
        except (ConnectionError, TimeoutError, OSError, ValueError) as exc:
            print(f"TUNNEL_RPC_REJECT peer={peer}: {exc}")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass


async def send_tunnel_rpc(
    host: str,
    port: int,
    identity: NodeIdentity,
    message_type: int,
    payload: bytes,
    expected_node_id: bytes,
    timeout: float = 5.0,
) -> Frame:
    reader, writer, peer_id = await open_tls_connection(
        host, port, identity, expected_node_id=expected_node_id, timeout=timeout
    )
    request_id = uuid.uuid4().bytes
    session_id = new_session_id()
    try:
        await write_secure_frame(
            writer,
            Frame(PROTOCOL_VERSION, message_type, 0, request_id, payload),
            session_id,
            0,
            timeout=timeout,
        )
        response = await read_secure_frame(reader, peer_id, None, session_id, 1, timeout=timeout)
        if response.frame.request_id != request_id:
            raise TunnelError("Ответ tunnel RPC содержит другой request_id")
        return response.frame
    finally:
        writer.close()
        await writer.wait_closed()


@dataclass
class TunnelCandidate:
    route: TunnelRoute
    score_ms: float
    lifecycle: TunnelLifecycle = field(init=False)

    def __post_init__(self) -> None:
        self.lifecycle = TunnelLifecycle(self.route.tunnel_id)


class TunnelPool:
    """Three-ready-tunnel pool with automatic relay-failure failover."""

    def __init__(
        self,
        origin: NodeIdentity,
        destination_public_key: bytes,
        destination: TunnelPeerServer,
        candidates: list[TunnelCandidate],
        history: TunnelHistory,
        standby_candidates: list[TunnelCandidate] | None = None,
    ) -> None:
        if len(candidates) < 3:
            raise TunnelError("Для пула требуется минимум три туннеля-кандидата")
        self.origin = origin
        self.destination_public_key = destination_public_key
        self.destination = destination
        self.candidates = candidates
        self.standby_candidates = list(standby_candidates or [])
        self.history = history
        self.active_candidate: TunnelCandidate | None = None

    async def build(self) -> None:
        for candidate in sorted(
            self.candidates, key=lambda item: (item.score_ms, item.route.tunnel_id)
        ):
            lifecycle = candidate.lifecycle
            lifecycle.transition(TunnelState.BUILDING, "начато построение маршрута")
            start = time.perf_counter()
            participants = [*candidate.route.relays, candidate.route.destination]
            acknowledgements = 0
            try:
                for participant in participants:
                    reply = await send_tunnel_rpc(
                        participant.address[0],
                        participant.address[1],
                        self.origin,
                        TUNNEL_BUILD_REQUEST,
                        candidate.route.to_payload(),
                        participant.node_id,
                    )
                    if reply.message_type != TUNNEL_BUILD_RESPONSE:
                        raise TunnelError("Ожидался BUILD_ACK")
                    ack = _decode(reply.payload)
                    if not ack.get("accepted") or ack.get("node_id") != participant.node_id.hex():
                        raise TunnelError("Участник не подтвердил построение туннеля")
                    acknowledgements += 1
                lifecycle.transition(
                    TunnelState.ACTIVE,
                    f"получены подтверждения всех участников ({acknowledgements})",
                )
                candidate.score_ms = (time.perf_counter() - start) * 1000
                print(
                    f"TUNNEL_ACTIVE id={candidate.route.tunnel_id.hex()} "
                    f"relays={len(candidate.route.relays)} score_ms={candidate.score_ms:.2f}"
                )
            except (ConnectionError, TimeoutError, OSError, ValueError) as exc:
                lifecycle.transition(TunnelState.DEGRADED, f"не удалось построить: {exc}")
                lifecycle.transition(TunnelState.DEAD, "построение отменено")
                print(f"TUNNEL_BUILD_FAILED id={candidate.route.tunnel_id.hex()}: {exc}")
        active = [
            candidate
            for candidate in self.candidates
            if candidate.lifecycle.state is TunnelState.ACTIVE
        ]
        if len(active) < 3:
            raise TunnelError(f"Для пула требуются три активных туннеля, построено {len(active)}")
        self.active_candidate = min(active, key=lambda item: (item.score_ms, item.route.tunnel_id))
        print(
            f"POOL_READY active={self.active_candidate.route.tunnel_id.hex()} prepared={len(active)}"
        )

    async def _build_standby(self) -> None:
        if not self.standby_candidates:
            known = {c.node_id: c for item in self.candidates for c in item.route.relays}
            alive = []
            for c in known.values():
                try:
                    response = await send_tunnel_rpc(
                        *c.address, self.origin, 1, b"probe", c.node_id
                    )
                    if response.message_type == 2:
                        alive.append(c)
                except (OSError, TimeoutError, ValueError):
                    continue
            route = self.candidates[0].route
            width = len(route.relays)
            occupied = {tuple(c.node_id for c in item.route.relays) for item in self.candidates}
            import itertools

            for chain in itertools.islice(itertools.permutations(alive, width), len(occupied) + 1):
                if tuple(c.node_id for c in chain) not in occupied:
                    fresh = TunnelRoute(
                        secrets.token_bytes(16),
                        self.origin.node_id,
                        chain,
                        route.destination,
                        route.ttl_seconds,
                        route.max_hops,
                    )
                    self.standby_candidates.append(TunnelCandidate(fresh, 0))
                    print("TUNNEL_RESELECT", fresh.tunnel_id.hex())
                    break
        while self.standby_candidates:
            candidate = self.standby_candidates.pop(0)
            print(
                f"TUNNEL_REBUILD_START candidate={candidate.route.tunnel_id.hex()} reason=relay failure"
            )
            candidate.lifecycle.transition(
                TunnelState.BUILDING, "автоматическое построение резервного маршрута"
            )
            started = time.perf_counter()
            try:
                for participant in [*candidate.route.relays, candidate.route.destination]:
                    reply = await send_tunnel_rpc(
                        participant.address[0],
                        participant.address[1],
                        self.origin,
                        TUNNEL_BUILD_REQUEST,
                        candidate.route.to_payload(),
                        participant.node_id,
                    )
                    if reply.message_type != TUNNEL_BUILD_RESPONSE:
                        raise TunnelError("Ожидался BUILD_ACK при восстановлении")
                    ack = _decode(reply.payload)
                    if not ack.get("accepted") or ack.get("node_id") != participant.node_id.hex():
                        raise TunnelError("Участник не подтвердил восстановленный маршрут")
                candidate.score_ms = (time.perf_counter() - started) * 1000
                candidate.lifecycle.transition(
                    TunnelState.ACTIVE, "резервный маршрут построен и подтверждён"
                )
                self.candidates.append(candidate)
                print(
                    f"TUNNEL_REBUILD_OK id={candidate.route.tunnel_id.hex()} score_ms={candidate.score_ms:.2f}"
                )
                return
            except (ConnectionError, TimeoutError, OSError, ValueError) as exc:
                candidate.lifecycle.transition(
                    TunnelState.DEGRADED, f"резервный маршрут недоступен: {exc}"
                )
                candidate.lifecycle.transition(TunnelState.DEAD, "не удалось восстановить маршрут")
                print(f"TUNNEL_REBUILD_FAILED id={candidate.route.tunnel_id.hex()} reason={exc}")

    async def send(self, plaintext: bytes, message_id: bytes | None = None) -> dict[str, Any]:
        if message_id is None:
            message_id = secrets.token_bytes(16)
        if self.active_candidate is None:
            raise TunnelError("Пул туннелей не построен")
        tried: set[bytes] = set()
        last_error: Exception | None = None
        while True:
            active = [
                candidate
                for candidate in self.candidates
                if candidate.lifecycle.state is TunnelState.ACTIVE
                and candidate.route.tunnel_id not in tried
            ]
            if not active:
                self.history.record(
                    message_id, b"\x00" * 16, "FAILED", str(last_error or "нет активного маршрута")
                )
                raise TunnelError(f"Доставка не удалась: {last_error or 'нет активного маршрута'}")
            candidate = self.active_candidate
            if candidate not in active:
                candidate = min(active, key=lambda item: (item.score_ms, item.route.tunnel_id))
                self.active_candidate = candidate
            route = candidate.route
            tried.add(route.tunnel_id)
            envelope = seal_message(
                self.origin,
                self.destination_public_key,
                route.tunnel_id,
                route.destination.node_id,
                plaintext,
                message_id=message_id,
                expires_at=route.expires_at,
                max_hops=route.max_hops,
            )
            first_relay = route.relays[0]
            try:
                reply = await send_tunnel_rpc(
                    first_relay.address[0],
                    first_relay.address[1],
                    self.origin,
                    TUNNEL_DATA_REQUEST,
                    envelope.to_payload(),
                    first_relay.node_id,
                )
                if reply.message_type != TUNNEL_DATA_RESPONSE:
                    raise TunnelError("Не получено сквозное подтверждение доставки")
                acknowledgement = check_ack(reply.payload, envelope)
                self.active_candidate = candidate
                self.history.record(
                    message_id,
                    route.tunnel_id,
                    "DELIVERED",
                    "duplicate" if acknowledgement.get("duplicate") else "delivered",
                )
                print(
                    f"TUNNEL_ACK message_id={message_id.hex()} "
                    f"status={'duplicate' if acknowledgement.get('duplicate') else 'delivered'} "
                    f"via={route.tunnel_id.hex()}"
                )
                return acknowledgement
            except (ConnectionError, TimeoutError, OSError, ValueError) as exc:
                last_error = exc
                candidate.lifecycle.transition(TunnelState.DEGRADED, f"отказ маршрута: {exc}")
                tried.add(route.tunnel_id)
                print(f"TUNNEL_DEGRADED id={route.tunnel_id.hex()} reason={exc}")
                backup = [item for item in active if item.route.tunnel_id != route.tunnel_id]
                if not backup:
                    if len(tried) <= len(self.candidates) and len(tried) <= 5:
                        await self._build_standby()
                    continue
                self.active_candidate = min(
                    backup, key=lambda item: (item.score_ms, item.route.tunnel_id)
                )
                print(
                    f"TUNNEL_SWITCH id={self.active_candidate.route.tunnel_id.hex()} reason=active relay failure"
                )
                if len(tried) <= 5:
                    await self._build_standby()

    async def close(self) -> None:
        for candidate in self.candidates:
            lifecycle = candidate.lifecycle
            if lifecycle.state in {TunnelState.ACTIVE, TunnelState.DEGRADED}:
                lifecycle.transition(TunnelState.CLOSING, "запрошено штатное закрытие")
                for participant in [*candidate.route.relays, candidate.route.destination]:
                    try:
                        await send_tunnel_rpc(
                            participant.address[0],
                            participant.address[1],
                            self.origin,
                            TUNNEL_CLOSE_REQUEST,
                            _encode({"tunnel_id": candidate.route.tunnel_id.hex()}),
                            participant.node_id,
                        )
                    except (ConnectionError, TimeoutError, OSError, ValueError):
                        pass
                lifecycle.transition(TunnelState.DEAD, "ресурсы маршрута освобождены")
                print(f"TUNNEL_DEAD id={candidate.route.tunnel_id.hex()}")
