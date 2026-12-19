import asyncio
import sqlite3
from types import SimpleNamespace
import pytest
from overlay_node.identity import NodeIdentity
from overlay_node.records import NodeRecord
from overlay_node.dht_store import DHTStore
from overlay_node.routing import RoutingTable
from overlay_node import dht
from overlay_node.file_transfer import FileTransferReceiver, split_file, message_id_for
from overlay_node.tunnel import TunnelIdentity, TunnelInbox, seal_message, TunnelError
from overlay_node.tunnel_runtime import check_ack, sign_ack


def test_stale_local_and_first_peer_cannot_hide_newer_version(tmp_path, monkeypatch):
    owner, reader, a, b = [NodeIdentity.load_or_create(tmp_path / x) for x in "orab"]
    records = [NodeRecord.create(owner, (("127.0.0.1", 9000),), v) for v in (1, 2, 3)]
    store = DHTStore()
    store.put(records[0])

    async def get(host, port, *args, **kw):
        sender = {1: a, 2: b}[port]
        return SimpleNamespace(
            responder_node_id=sender.node_id,
            responder_public_key=sender.public_key_bytes,
            contacts=[],
            record=records[port],
        )

    monkeypatch.setattr(dht, "request_find_value", get)
    for order in ((1, 2), (2, 1)):
        result = asyncio.run(
            dht.iterative_find_value(
                records[0].dht_key,
                reader,
                RoutingTable(reader.node_id),
                store,
                tuple(("127.0.0.1", i) for i in order),
            )
        )
        assert result.record == records[2]
    assert store.get(records[0].dht_key) == records[2]
    records[1] = NodeRecord.create(owner, (("127.0.0.1", 9010),), 3)
    with pytest.raises(ValueError, match="Конфликт"):
        asyncio.run(
            dht.iterative_find_value(
                records[0].dht_key, reader, RoutingTable(reader.node_id), store, (("127.0.0.1", 1),)
            )
        )


def test_destination_signature_and_request_binding(tmp_path):
    sender, dest, relay = [NodeIdentity.load_or_create(tmp_path / x) for x in "sdr"]
    key = TunnelIdentity.load_or_create(tmp_path / "d").public_key_bytes

    def envelope():
        return seal_message(sender, key, b"T" * 16, dest.node_id, b"hello", b"M" * 16)

    m = envelope()
    ack = sign_ack(dest, m, False)
    assert check_ack(ack, m)["delivered"]
    for raw, body in [
        (sign_ack(relay, m, False), m),
        (ack, envelope()),
        (ack.replace(b"false", b"true"), m),
        (b'{"delivered":true}', m),
    ]:
        with pytest.raises(TunnelError):
            check_ack(raw, body)


def test_inbox_and_chunks_recover_on_both_sides_of_commit(tmp_path, monkeypatch):
    sender, dest = [NodeIdentity.load_or_create(tmp_path / x) for x in "sd"]
    key = TunnelIdentity.load_or_create(tmp_path / "d").public_key_bytes
    db = tmp_path / "inbox.db"
    inbox = TunnelInbox(db)

    def restart():
        receiver = FileTransferReceiver(tmp_path / "files")
        receiver.bind(db)
        return receiver

    r = restart()
    data = b"hello" * 20
    blocks = split_file(data, 64, b"F" * 16)

    def send(b):
        return inbox.accept(
            seal_message(sender, key, b"T" * 16, dest.node_id, b.to_payload(), message_id_for(b)),
            b.to_payload(),
            r,
        )

    def crash(*args):
        raise RuntimeError("simulated crash")

    with monkeypatch.context() as mp:
        mp.setattr(r, "stage", crash)
        with pytest.raises(RuntimeError):
            send(blocks[0])
    assert not inbox.contains(sender.node_id, message_id_for(blocks[0]))
    assert send(blocks[0])
    inbox = TunnelInbox(db)
    r = restart()
    assert not send(blocks[0])
    monkeypatch.setattr(r, "materialize", crash)
    with pytest.raises(RuntimeError):
        send(blocks[1])
    r = restart()
    assert not send(blocks[1])
    assert r.completed[blocks[0].transfer_id].read_bytes() == data
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT count(*) FROM blocks").fetchone() == (2,)
        assert conn.execute("SELECT count(*) FROM received_messages").fetchone() == (2,)


def test_alias_normalization_owner_version_and_signature(tmp_path):
    from overlay_node.extensions import Alias
    from dataclasses import replace

    owner, other = [NodeIdentity.load_or_create(tmp_path / x) for x in "ab"]
    a = Alias.issue("  НОДА ", owner, 1)
    b = Alias.issue("нода", owner, 2)
    fake = Alias.issue("нода", other, 20)
    assert a.dht_key == b.dht_key
    assert Alias.resolve([a, b, fake, replace(a, version=50)], owner.node_id) == b
    with pytest.raises(ValueError):
        Alias.resolve([replace(a, name="wrong")], owner.node_id)


def test_empty_standby_recovers_with_new_chain(tmp_path, monkeypatch):
    import tunnel_experiment as experiment
    from overlay_node.tunnel_runtime import TunnelPool

    class EmptyPool(TunnelPool):
        def __init__(self, *args, **kw):
            super().__init__(*args, **kw)
            self.standby_candidates.clear()

        async def _build_standby(self):
            old = {c.route.tunnel_id for c in self.candidates}
            await super()._build_standby()
            assert self.candidates[-1].route.tunnel_id not in old

    monkeypatch.setattr(experiment, "TunnelPool", EmptyPool)
    result = asyncio.run(experiment.run_experiment(str(tmp_path), "127.0.0.1", 0, "fault", 1))
    assert len(set(result["message_ids"])) == 2


def test_full_bucket_uses_authenticated_ping_on_learning(tmp_path, monkeypatch):
    from overlay_node.lookup import learn
    from overlay_node.routing import Contact
    import overlay_node.lookup as mod

    identity = NodeIdentity.load_or_create(tmp_path)
    table = RoutingTable(identity.node_id, 1)

    def make(i):
        return Contact(
            bytes([identity.node_id[0] ^ 128]) + bytes([i]) * 31, ("127.0.0.1", 9100 + i)
        )

    a, b = make(1), make(2)
    table.add_contact(a)
    calls = []

    async def probe(*args, expected_node_id, **kw):
        calls.append(expected_node_id)
        if len(calls) == 2:
            raise TimeoutError()

    monkeypatch.setattr(mod, "request_ping", probe)
    asyncio.run(learn(table, identity, b))
    assert table.closest(b.node_id)[0].node_id == a.node_id
    asyncio.run(learn(table, identity, b))
    assert table.closest(b.node_id)[0].node_id == b.node_id
    assert calls == [a.node_id, a.node_id]


def test_ake_vector():
    from overlay_node.ake import Exchange
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.exceptions import InvalidTag

    a, b = [NodeIdentity(Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32)) for n in (1, 2)]
    x = Exchange(
        a,
        b.node_id,
        True,
        private=X25519PrivateKey.from_private_bytes(bytes([3]) * 32),
        nonce=b"A" * 32,
    )
    y = Exchange(
        b,
        a.node_id,
        False,
        private=X25519PrivateKey.from_private_bytes(bytes([4]) * 32),
        nonce=b"B" * 32,
    )
    sx = x.prove(y.hello)
    sy = y.prove(x.hello)
    with pytest.raises(ValueError):
        x.finish(sx)
    tx, rx = x.finish(sy), y.finish(sx)
    one, two = tx.seal(b"test"), rx.seal(b"test")
    assert one != two and rx.open(one) == tx.open(two) == b"test"
    with pytest.raises(InvalidTag):
        rx.open(one)
    assert one.hex() == "065240c9a69107445610c630806e0314f087c2ad"


def test_restart_between_encrypted_blocks(tmp_path):
    from overlay_node.tunnel_runtime import TunnelPeerServer, TunnelPool, TunnelCandidate
    from overlay_node.tunnel import TunnelRoute, TunnelHistory
    import secrets

    async def scenario():
        origin = NodeIdentity.load_or_create(tmp_path / "origin")
        relays = [
            await TunnelPeerServer(tmp_path / str(i), "127.0.0.1", 0).start() for i in range(6)
        ]
        chunks = split_file(b"restart" * 14, 64, b"R" * 16)
        try:
            for phase in range(2):
                receiver = FileTransferReceiver(tmp_path / "received")
                dest = await TunnelPeerServer(
                    tmp_path / "dest", "127.0.0.1", 0, application_handler=receiver
                ).start()
                candidates = [
                    TunnelCandidate(
                        TunnelRoute(
                            secrets.token_bytes(16),
                            origin.node_id,
                            (relays[i].contact, relays[i + 1].contact),
                            dest.contact,
                        ),
                        float(i),
                    )
                    for i in (0, 2, 4)
                ]
                pool = TunnelPool(
                    origin,
                    dest.tunnel_identity.public_key_bytes,
                    dest,
                    candidates,
                    TunnelHistory(tmp_path / "history.db"),
                )
                try:
                    await pool.build()
                    for i, block in enumerate(chunks[: phase + 1]):
                        reply = await pool.send(block.to_payload(), message_id_for(block))
                        assert reply["duplicate"] == (phase == 1 and i == 0)
                finally:
                    await pool.close()
                    await dest.close()
            assert receiver.completed[b"R" * 16].read_bytes() == b"restart" * 14
        finally:
            for peer in relays:
                await peer.close()

    asyncio.run(scenario())
