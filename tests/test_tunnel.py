import asyncio
import secrets
from dataclasses import replace

import pytest

from overlay_node.identity import NodeIdentity
from overlay_node.routing import Contact
from overlay_node.tunnel import (
    TunnelError,
    TunnelIdentity,
    TunnelLifecycle,
    TunnelRoute,
    TunnelState,
    open_message,
    seal_message,
)
from tunnel_experiment import run_experiment


def test_tunnel_route_rejects_loops_short_paths_and_too_small_hop_limit(tmp_path):
    origin = NodeIdentity.load_or_create(tmp_path / "origin")
    relay_a = NodeIdentity.load_or_create(tmp_path / "relay-a")
    relay_b = NodeIdentity.load_or_create(tmp_path / "relay-b")
    destination = NodeIdentity.load_or_create(tmp_path / "destination")
    contact_a = Contact(relay_a.node_id, ("127.0.0.1", 9501))
    contact_b = Contact(relay_b.node_id, ("127.0.0.1", 9502))
    destination_contact = Contact(destination.node_id, ("127.0.0.1", 9503))

    with pytest.raises(TunnelError, match="петлю"):
        TunnelRoute(
            secrets.token_bytes(16),
            origin.node_id,
            (contact_a, Contact(origin.node_id, ("127.0.0.1", 9500))),
            destination_contact,
        )
    with pytest.raises(TunnelError, match="минимум два"):
        TunnelRoute(secrets.token_bytes(16), origin.node_id, (contact_a,), destination_contact)
    with pytest.raises(TunnelError, match="max_hops"):
        TunnelRoute(
            secrets.token_bytes(16),
            origin.node_id,
            (contact_a, contact_b),
            destination_contact,
            max_hops=2,
        )

    route = TunnelRoute(
        secrets.token_bytes(16),
        origin.node_id,
        (contact_a, contact_b),
        destination_contact,
        max_hops=3,
    )
    assert TunnelRoute.from_payload(route.to_payload()) == route


def test_tunnel_message_is_end_to_end_encrypted_authenticated_and_bound_to_destination(tmp_path):
    sender = NodeIdentity.load_or_create(tmp_path / "sender")
    recipient = NodeIdentity.load_or_create(tmp_path / "recipient")
    recipient_tunnel_key = TunnelIdentity.load_or_create(tmp_path / "recipient")
    relay = NodeIdentity.load_or_create(tmp_path / "relay")
    relay_tunnel_key = TunnelIdentity.load_or_create(tmp_path / "relay")
    plaintext = b"STAGE5_PRIVATE_MESSAGE"
    tunnel_id = secrets.token_bytes(16)
    envelope = seal_message(
        sender,
        recipient_tunnel_key.public_key_bytes,
        tunnel_id,
        recipient.node_id,
        plaintext,
    )

    assert plaintext not in envelope.to_payload()
    assert open_message(recipient, recipient_tunnel_key, envelope) == plaintext
    with pytest.raises(TunnelError, match="другому NodeID"):
        open_message(relay, relay_tunnel_key, envelope)

    tampered = replace(
        envelope, ciphertext=bytes([envelope.ciphertext[0] ^ 1]) + envelope.ciphertext[1:]
    )
    with pytest.raises(TunnelError, match="Подпись"):
        open_message(recipient, recipient_tunnel_key, tampered)


def test_tunnel_lifecycle_accepts_documented_states_and_rejects_invalid_transition():
    lifecycle = TunnelLifecycle(secrets.token_bytes(16))
    lifecycle.transition(TunnelState.BUILDING, "build started")
    lifecycle.transition(TunnelState.ACTIVE, "all relay acknowledgements received")
    lifecycle.transition(TunnelState.DEGRADED, "relay stopped")
    lifecycle.transition(TunnelState.CLOSING, "closed")
    lifecycle.transition(TunnelState.DEAD, "resources released")
    assert [event["state"] for event in lifecycle.events] == [
        "BUILDING",
        "ACTIVE",
        "DEGRADED",
        "CLOSING",
        "DEAD",
    ]
    with pytest.raises(TunnelError, match="Недопустимый переход"):
        lifecycle.transition(TunnelState.ACTIVE, "cannot revive dead tunnel")


def test_stage5_network_demo_builds_relays_encrypts_deduplicates_and_recovers(tmp_path):
    asyncio.run(run_experiment(str(tmp_path / "stage5"), "127.0.0.1", 0, "stage5 test payload"))
