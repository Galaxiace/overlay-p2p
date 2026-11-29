import asyncio
import uuid
from types import SimpleNamespace

import pytest

from overlay_node import demo
from overlay_node.demo import _handle_client, request_find_node
from overlay_node.identity import NodeIdentity
from overlay_node.protocol import FindNodeRequest, MessageType
from overlay_node import rpc
from overlay_node.rpc import PersistentRPCConnection, request_ping
from overlay_node.routing import RoutingTable
from overlay_node.secure_session import (
    PersistentReplayGuard,
    ReplayGuard,
    new_session_id,
    open_tls_connection,
    read_secure_frame,
    start_tls_server,
    write_secure_frame,
    SecureSessionError,
)
from overlay_node.transport.frame import Frame, PROTOCOL_VERSION, encode_frame


def test_ping_rejects_response_with_mismatched_request_id(tmp_path, monkeypatch):
    class DummyWriter:
        def close(self):
            pass

        async def wait_closed(self):
            pass

    async def scenario():
        identity = NodeIdentity.load_or_create(tmp_path / "requester")
        writer = DummyWriter()
        peer_id = b"p" * 32

        async def fake_open_tls_connection(*args, **kwargs):
            return asyncio.StreamReader(), writer, peer_id

        async def fake_write_secure_frame(*args, **kwargs):
            return None

        async def fake_read_secure_frame(*args, **kwargs):
            return SimpleNamespace(
                frame=Frame(
                    PROTOCOL_VERSION,
                    MessageType.PONG,
                    0,
                    b"x" * 16,
                    b"PONG",
                )
            )

        monkeypatch.setattr(rpc, "open_tls_connection", fake_open_tls_connection)
        monkeypatch.setattr(rpc, "write_secure_frame", fake_write_secure_frame)
        monkeypatch.setattr(rpc, "read_secure_frame", fake_read_secure_frame)

        with pytest.raises(ValueError, match="request_id"):
            await rpc.request_ping("127.0.0.1", 9000, identity)

    asyncio.run(scenario())


def test_find_node_rpc_returns_verified_peer_and_contact(tmp_path):
    async def scenario():
        responder = NodeIdentity.load_or_create(tmp_path / "responder")
        requester = NodeIdentity.load_or_create(tmp_path / "requester")
        table = RoutingTable(responder.node_id)

        async def handle(reader, writer):
            port = writer.get_extra_info("sockname")[1]
            await _handle_client(
                reader,
                writer,
                responder,
                table,
                ("127.0.0.1", port),
            )

        server = await start_tls_server(handle, "127.0.0.1", 0, responder)
        port = server.sockets[0].getsockname()[1]
        try:
            with pytest.raises(SecureSessionError, match="expected contact"):
                await request_find_node(
                    "127.0.0.1",
                    port,
                    requester,
                    responder.node_id,
                    expected_node_id=b"z" * 32,
                )
            response = await request_find_node("127.0.0.1", port, requester, responder.node_id)
            assert response.responder_node_id == responder.node_id
            assert any(contact.node_id == responder.node_id for contact in response.contacts)
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


def test_tls_authenticated_node_cannot_claim_another_node_id(tmp_path):
    async def scenario():
        responder = NodeIdentity.load_or_create(tmp_path / "responder")
        authenticated_client = NodeIdentity.load_or_create(tmp_path / "client-a")
        substituted_identity = NodeIdentity.load_or_create(tmp_path / "client-b")
        table = RoutingTable(responder.node_id)

        async def handle(reader, writer):
            await _handle_client(
                reader,
                writer,
                responder,
                table,
                ("127.0.0.1", writer.get_extra_info("sockname")[1]),
                verbose=False,
            )

        server = await start_tls_server(handle, "127.0.0.1", 0, responder)
        port = server.sockets[0].getsockname()[1]
        reader, writer, peer_id = await open_tls_connection(
            "127.0.0.1",
            port,
            authenticated_client,
            expected_node_id=responder.node_id,
        )
        request_id = uuid.uuid4().bytes
        forged_request = FindNodeRequest.for_identity(substituted_identity, responder.node_id)
        try:
            await write_secure_frame(
                writer,
                Frame(
                    PROTOCOL_VERSION,
                    MessageType.FIND_NODE_REQUEST,
                    0,
                    request_id,
                    forged_request.to_payload(),
                ),
                new_session_id(),
                counter=0,
            )
            # The authenticated certificate says client A; payload claims client B.
            assert await asyncio.wait_for(reader.read(1), timeout=2) == b""
        finally:
            writer.close()
            await writer.wait_closed()
            server.close()
            await server.wait_closed()
        assert authenticated_client.node_id != substituted_identity.node_id
        assert peer_id == responder.node_id

    asyncio.run(scenario())


def test_malformed_rpc_and_disconnect_do_not_stop_node_listener(tmp_path):
    async def scenario():
        responder = NodeIdentity.load_or_create(tmp_path / "responder")
        client = NodeIdentity.load_or_create(tmp_path / "client")
        table = RoutingTable(responder.node_id)

        async def handle(reader, writer):
            await _handle_client(
                reader,
                writer,
                responder,
                table,
                ("127.0.0.1", writer.get_extra_info("sockname")[1]),
                verbose=False,
            )

        server = await start_tls_server(handle, "127.0.0.1", 0, responder)
        port = server.sockets[0].getsockname()[1]
        try:
            # An unsupported application type gets an error response, while
            # malformed request data closes only that connection.
            reader, writer, peer_id = await open_tls_connection(
                "127.0.0.1", port, client, expected_node_id=responder.node_id
            )
            session_id = new_session_id()
            request_id = uuid.uuid4().bytes
            await write_secure_frame(
                writer,
                Frame(PROTOCOL_VERSION, 99, 0, request_id, b"unknown"),
                session_id,
                counter=0,
            )
            response = await read_secure_frame(
                reader, peer_id, None, session_id, expected_counter=1
            )
            assert response.frame.message_type == MessageType.ERROR
            writer.close()
            await writer.wait_closed()

            reader, writer, _peer_id = await open_tls_connection(
                "127.0.0.1", port, client, expected_node_id=responder.node_id
            )
            await write_secure_frame(
                writer,
                Frame(
                    PROTOCOL_VERSION,
                    MessageType.FIND_NODE_REQUEST,
                    0,
                    uuid.uuid4().bytes,
                    b"not-json",
                ),
                new_session_id(),
                counter=0,
            )
            assert await asyncio.wait_for(reader.read(1), timeout=2) == b""
            writer.close()
            await writer.wait_closed()

            reader, writer, _peer_id = await open_tls_connection(
                "127.0.0.1", port, client, expected_node_id=responder.node_id
            )
            await write_secure_frame(
                writer,
                Frame(
                    PROTOCOL_VERSION + 1,
                    MessageType.PING,
                    0,
                    uuid.uuid4().bytes,
                    b"wrong-version",
                ),
                new_session_id(),
                counter=0,
            )
            assert await asyncio.wait_for(reader.read(1), timeout=2) == b""
            writer.close()
            await writer.wait_closed()

            # A client that disconnects mid-frame must also leave the listener
            # available to a later, well-formed independent RPC.
            reader, writer, _peer_id = await open_tls_connection(
                "127.0.0.1", port, client, expected_node_id=responder.node_id
            )
            incomplete = encode_frame(
                Frame(PROTOCOL_VERSION, 254, 0, uuid.uuid4().bytes, b"payload")
            )[:-2]
            writer.write(incomplete)
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            await asyncio.sleep(0)

            await request_ping("127.0.0.1", port, client, expected_node_id=responder.node_id)
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


def test_persistent_tls_connection_carries_multiple_rpc_requests(tmp_path):
    async def scenario():
        responder = NodeIdentity.load_or_create(tmp_path / "responder")
        client = NodeIdentity.load_or_create(tmp_path / "client")
        table = RoutingTable(responder.node_id)
        accepted_connections = []

        async def handle(reader, writer):
            accepted_connections.append(writer.get_extra_info("peername"))
            await _handle_client(
                reader,
                writer,
                responder,
                table,
                ("127.0.0.1", writer.get_extra_info("sockname")[1]),
                verbose=False,
            )

        server = await start_tls_server(handle, "127.0.0.1", 0, responder)
        port = server.sockets[0].getsockname()[1]
        connection = await PersistentRPCConnection.connect(
            "127.0.0.1", port, client, expected_node_id=responder.node_id
        )
        try:
            for index in range(3):
                response = await connection.request(
                    MessageType.PING, f"ping-{index}".encode("ascii")
                )
                assert response.message_type == MessageType.PONG
                assert response.payload == f"PONG: ping-{index}".encode("ascii")
            assert connection._next_counter == 3
            assert len(accepted_connections) == 1
        finally:
            await connection.close()
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


def test_persistent_tls_connection_closes_after_configured_idle_timeout(tmp_path):
    async def scenario():
        responder = NodeIdentity.load_or_create(tmp_path / "responder")
        client = NodeIdentity.load_or_create(tmp_path / "client")
        table = RoutingTable(responder.node_id)

        async def handle(reader, writer):
            await _handle_client(
                reader,
                writer,
                responder,
                table,
                ("127.0.0.1", writer.get_extra_info("sockname")[1]),
                verbose=False,
                session_idle_timeout=0.1,
            )

        server = await start_tls_server(handle, "127.0.0.1", 0, responder)
        port = server.sockets[0].getsockname()[1]
        reader, writer, _peer_id = await open_tls_connection(
            "127.0.0.1", port, client, expected_node_id=responder.node_id
        )
        try:
            assert await asyncio.wait_for(reader.read(1), timeout=2) == b""
        finally:
            writer.close()
            await writer.wait_closed()
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


def test_per_connection_rpc_rate_limit_does_not_stop_listener(tmp_path):
    async def scenario():
        responder = NodeIdentity.load_or_create(tmp_path / "responder")
        client = NodeIdentity.load_or_create(tmp_path / "client")
        table = RoutingTable(responder.node_id)

        async def handle(reader, writer):
            await _handle_client(
                reader,
                writer,
                responder,
                table,
                ("127.0.0.1", writer.get_extra_info("sockname")[1]),
                verbose=False,
                max_rpc_requests_per_second=2,
            )

        server = await start_tls_server(handle, "127.0.0.1", 0, responder)
        port = server.sockets[0].getsockname()[1]
        connection = await PersistentRPCConnection.connect(
            "127.0.0.1", port, client, expected_node_id=responder.node_id
        )
        try:
            for index in range(2):
                response = await connection.request(MessageType.PING, f"load-{index}".encode())
                assert response.message_type == MessageType.PONG
            with pytest.raises((ConnectionError, TimeoutError, OSError, ValueError)):
                await connection.request(MessageType.PING, b"over-limit")
            await request_ping("127.0.0.1", port, client, expected_node_id=responder.node_id)
        finally:
            await connection.close()
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


def test_authenticated_request_replay_is_rejected_after_server_restart(tmp_path, monkeypatch):
    async def scenario():
        responder = NodeIdentity.load_or_create(tmp_path / "responder")
        client = NodeIdentity.load_or_create(tmp_path / "client")
        table = RoutingTable(responder.node_id)
        journal_path = tmp_path / "state" / "replay.sqlite3"
        request_id = b"durable-request!"  # Exactly 16 bytes.
        assert len(request_id) == 16

        def make_server():
            persistent_guard = PersistentReplayGuard(journal_path)
            memory_guard = ReplayGuard()
            monkeypatch.setattr(demo, "_replay_guard_for", lambda _node_id: memory_guard)

            async def handle(reader, writer):
                await _handle_client(
                    reader,
                    writer,
                    responder,
                    table,
                    ("127.0.0.1", writer.get_extra_info("sockname")[1]),
                    verbose=False,
                    persistent_replay_guard=persistent_guard,
                )

            return handle

        async def send_request(port: int, expect_pong: bool) -> None:
            reader, writer, peer_id = await open_tls_connection(
                "127.0.0.1", port, client, expected_node_id=responder.node_id
            )
            session_id = new_session_id()
            try:
                await write_secure_frame(
                    writer,
                    Frame(PROTOCOL_VERSION, MessageType.PING, 0, request_id, b"once"),
                    session_id,
                    counter=0,
                )
                if expect_pong:
                    response = await read_secure_frame(
                        reader, peer_id, None, session_id, expected_counter=1
                    )
                    assert response.frame.message_type == MessageType.PONG
                else:
                    assert await asyncio.wait_for(reader.read(1), timeout=2) == b""
            finally:
                writer.close()
                await writer.wait_closed()

        server = await start_tls_server(make_server(), "127.0.0.1", 0, responder)
        port = server.sockets[0].getsockname()[1]
        try:
            await send_request(port, expect_pong=True)
        finally:
            server.close()
            await server.wait_closed()

        # A new handler gets a fresh in-memory cache and journal object, while
        # the SQLite file survives exactly as it would across process restart.
        server = await start_tls_server(make_server(), "127.0.0.1", 0, responder)
        port = server.sockets[0].getsockname()[1]
        try:
            await send_request(port, expect_pong=False)
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())
