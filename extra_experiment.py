import sys
import asyncio
import time
import random
import csv
import struct
import json
import tempfile
from pathlib import Path
from dataclasses import asdict

sys.path.insert(0, str(Path(__file__).parent / "src"))
from overlay_node.extensions import Profile
from overlay_node.tunnel_runtime import TunnelPeerServer, send_tunnel_rpc
from overlay_node.identity import NodeIdentity


async def paths(root, out):
    from overlay_node.demo import _create_peer_server
    from overlay_node.lookup import iterative_find_node
    from overlay_node.routing import Contact, RoutingTable

    nodes = [await _create_peer_server("127.0.0.1", 0, str(root / f"path{i}")) for i in range(3)]
    dest = nodes[2][1].node_id
    sender = NodeIdentity.load_or_create(root / "path-sender")
    reports = []
    try:
        for _, _, table, _, _ in nodes[:2]:
            table.add_contact(Contact(dest, ("127.0.0.1", nodes[2][-1])))
        for phase in ["baseline", "first_offline"]:
            if phase == "first_offline":
                nodes[0][0].close()
                await nodes[0][0].wait_closed()
            results = await asyncio.gather(
                *(
                    iterative_find_node(
                        dest, sender, RoutingTable(sender.node_id), (("127.0.0.1", node[-1]),)
                    )
                    for node in nodes[:2]
                )
            )
            found = [bool(r.found and r.found.node_id == dest) for r in results]
            if found != [phase == "baseline", True]:
                raise RuntimeError(found)
            reports.append(
                dict(
                    phase=phase,
                    target=dest.hex(),
                    found=found,
                    iterations=[r.iterations for r in results],
                    errors=[r.errors for r in results],
                )
            )
        (out / "paths.json").write_text(json.dumps(reports, indent=2))
    finally:
        for node in nodes:
            node[0].close()
            await node[0].wait_closed()


async def compare(root, out):
    await paths(root, out)
    rng = random.Random(7012026)
    origin = NodeIdentity.load_or_create(root / "origin")
    peers = [await TunnelPeerServer(root / str(i), "127.0.0.1", 0).start() for i in range(6)]
    profiles = [Profile(p.host) for p in peers]
    rows = []
    try:
        for step in range(15):
            if step == 3:
                await peers[0].close()
            if step == 8:
                await peers[2].close()
            for mode in ("random", "ema"):
                choices = list(range(6))
                used = set()
                for hop in range(3):
                    i = (
                        rng.choice(choices)
                        if mode == "random"
                        else min(choices, key=lambda i: profiles[i].cost(used))
                    )
                    choices.remove(i)
                    p = peers[i]
                    used.add(profiles[i].subnet)
                    t = time.perf_counter()
                    try:
                        response = await send_tunnel_rpc(
                            p.host, p.port, origin, 1, b"probe", p.identity.node_id
                        )
                        ok = response.message_type == 2
                    except (ValueError, OSError, TimeoutError):
                        ok = False
                    ms = 1000 * (time.perf_counter() - t)
                    if mode == "ema":
                        profiles[i].observe(ms, ok)
                    rows.append(
                        dict(
                            step=step,
                            mode=mode,
                            hop=hop,
                            peer=i,
                            ok=ok,
                            ms=ms,
                            subnet=profiles[i].subnet,
                            **asdict(profiles[i]),
                        )
                    )
    finally:
        for p in peers:
            await p.close()
    with (out / "profiles.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    for mode in ("random", "ema"):
        print(mode, sum(r["ok"] for r in rows if r["mode"] == mode), "/45")


if __name__ == "__main__":
    out = Path("results/extra")
    out.mkdir(parents=True, exist_ok=True)
    with (out / "serialization.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["contacts", "json_bytes", "binary_bytes"])
        for n in (1, 3, 4, 16):
            contacts = [(bytes([i]) * 32, bytes([127, 0, 0, 1]), 9000 + i) for i in range(n)]
            j = json.dumps(
                [dict(node_id=k.hex(), host="127.0.0.1", port=p) for k, h, p in contacts],
                separators=(",", ":"),
            ).encode()
            b = b"".join(struct.pack("!32s4sH", *c) for c in contacts)
            assert list(struct.iter_unpack("!32s4sH", b)) == contacts
            w.writerow([n, len(j), len(b)])
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(compare(Path(tmp), out))
