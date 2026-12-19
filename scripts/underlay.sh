#!/usr/bin/env bash
# Linux: run from repository root in a disposable VM with iproute2 and CAP_NET_ADMIN.
set -euo pipefail
py="${1:-$PWD/.venv/bin/python}"
out="results/net-$(date +%Y%m%d-%H%M%S)-$$"
mkdir -p "$out"
a="ov-a-$$"
b="ov-b-$$"
c="ov-c-$$"
made=()
cleanup(){
  for n in "${made[@]}"; do
    for pid in $(ip netns pids "$n"); do kill "$pid" 2>/dev/null || :; done
    ip netns del "$n"
  done
}
trap cleanup EXIT
for n in "$a" "$b" "$c"; do
  ip netns add "$n"
  made+=("$n")
  ip -n "$n" link set lo up
done
edge(){
  ip -n "$1" link add "$2" type veth peer name "$3" netns "$4"
  ip -n "$1" addr add "$5/30" dev "$2"
  ip -n "$4" addr add "$6/30" dev "$3"
  ip -n "$1" link set "$2" up
  ip -n "$4" link set "$3" up
}
edge "$a" ab ba "$b" 10.81.0.1 10.81.0.2
edge "$b" bc cb "$c" 10.81.0.5 10.81.0.6
ip netns exec "$b" sysctl -qw net.ipv4.ip_forward=0
for n in "${made[@]}"; do ip -n "$n" route >> "$out/routes.txt"; done
ip netns exec "$a" ping -c 2 10.81.0.2 >> "$out/links.txt"
ip netns exec "$b" ping -c 2 10.81.0.6 >> "$out/links.txt"
if ip -n "$a" route get 10.81.0.6 >> "$out/links.txt" 2>&1; then exit 1; fi
if ip netns exec "$a" ping -c 1 -W 1 10.81.0.6 >> "$out/links.txt" 2>&1; then exit 1; fi
ip netns exec "$b" "$py" -u peer_demo.py node --host 10.81.0.2 --port 9100 --state-dir .state/net-b > "$out/node.log" 2>&1 &
for i in {1..50}; do
  if grep -q 'NodeID' "$out/node.log"; then break; fi
  sleep .2
done
target=$(grep -Eo '[0-9a-f]{64}' "$out/node.log" | head -1)
for phase in baseline delay loss; do
  if [[ $phase != baseline ]]; then
    loss=0
    if [[ $phase == loss ]]; then loss=1; fi
    ip netns exec "$a" tc qdisc replace dev ab root netem delay 20ms loss "$loss%"
  fi
  ip netns exec "$a" tc qdisc show dev ab >> "$out/settings.txt"
  ip netns exec "$a" "$py" - "$phase" "$target" "$out" <<'PY'
import sys,time,asyncio,csv
sys.path.insert(0,'src')
from overlay_node.identity import NodeIdentity
from overlay_node.rpc import request_find_node
phase,target,out=sys.argv[1:]
identity=NodeIdentity.load_or_create('.state/net-a')
async def run():
    with open(f'{out}/{phase}.csv','w') as f:
        w=csv.writer(f)
        w.writerow(['trial','ms','responder','error'])
        good=0
        for i in range(30):
            start=time.perf_counter()
            try:
                result=await request_find_node('10.81.0.2',9100,identity,bytes.fromhex(target),expected_node_id=bytes.fromhex(target))
                assert result.responder_node_id.hex()==target
                good+=1
                w.writerow([i,1000*(time.perf_counter()-start),target,''])
            except (OSError,TimeoutError,ValueError) as e:
                w.writerow([i,1000*(time.perf_counter()-start),'',str(e)])
        if not good:raise RuntimeError('no successful queries')
asyncio.run(run())
PY
done
echo "$out"
