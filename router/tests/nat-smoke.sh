#!/usr/bin/env bash
# Isolated single-interface NAT test. Does not change the host's routes/firewall.
set -euo pipefail
[[ $EUID -eq 0 ]] || { printf 'Network-namespace tests require root.\n' >&2; exit 1; }
cd -- "$(dirname -- "$0")/.."
binary="$PWD/build/natdeck"
[[ -x "$binary" ]] || { printf 'Build the binary first.\n' >&2; exit 1; }
tmp=$(mktemp -d /tmp/natdeck-test.XXXXXXXX)
tag="nd$$"
sw="${tag}s"; r="${tag}r"; c="${tag}c"; w="${tag}w"
server=''
cleanup() {
  if [[ -n "$server" ]]; then kill "$server" 2>/dev/null || true; fi
  for ns in "$c" "$w" "$r" "$sw"; do ip netns del "$ns" 2>/dev/null || true; done
  if [[ "$tmp" == /tmp/natdeck-test.* ]]; then rm -rf -- "$tmp"; fi
}
trap cleanup EXIT
for ns in "$sw" "$r" "$c" "$w"; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip -n "$sw" link add br0 type bridge
ip -n "$sw" link set br0 up
for entry in "r:$r" "c:$c" "w:$w"; do
  port="p${entry%%:*}"; ns="${entry#*:}"
  ip -n "$sw" link add "$port" type veth peer name eth0 netns "$ns"
  ip -n "$sw" link set "$port" master br0
  ip -n "$sw" link set "$port" up
  ip -n "$ns" link set eth0 up
done
ip -n "$r" addr add 111.1.1.30/24 dev eth0
ip -n "$r" addr add 192.168.10.1/24 dev eth0
ip -n "$r" route add default via 111.1.1.254
ip -n "$c" addr add 192.168.10.2/24 dev eth0
ip -n "$c" route add default via 192.168.10.1
ip -n "$w" addr add 111.1.1.254/24 dev eth0
ip -n "$w" route add 192.168.10.0/24 via 111.1.1.30
ip netns exec "$r" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$r" sysctl -qw net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0
python3 - "$tmp/config.json" <<'PY'
import json,sys
c=json.load(open('config.example.json'))
c['nat'].update(enabled=True,wan='eth0',lan='eth0',subnets=['192.168.10.0/24'])
json.dump(c,open(sys.argv[1],'w'))
PY
"$binary" -render "$tmp/config.json" > "$tmp/rules.json"
python3 - "$tmp" <<'PY'
import json,sys,pathlib
p=pathlib.Path(sys.argv[1]);(p/'rules.nft').write_text(json.loads((p/'rules.json').read_text())['nft'])
PY
ip netns exec "$r" nft --check -f "$tmp/rules.nft"
ip netns exec "$r" nft -f "$tmp/rules.nft"
ip netns exec "$w" python3 - "$tmp/ready" <<'PY' &
import socket,sys,pathlib
s=socket.socket();s.settimeout(10);s.bind(('111.1.1.254',18080));s.listen();pathlib.Path(sys.argv[1]).write_text('ready')
c,peer=s.accept();c.sendall(peer[0].encode());c.close();s.close()
PY
server=$!
for _ in {1..30}; do [[ -f "$tmp/ready" ]] && break; sleep .1; done
ip netns exec "$c" python3 - <<'PY'
import socket
with socket.create_connection(('111.1.1.254',18080),3) as s:
    observed=s.recv(100).decode()
    assert observed=='111.1.1.30',f'NAT source mismatch: {observed}'
print('PASS: shared-interface TCP NAT and reply traffic')
PY
wait "$server"; server=''
rm -- "$tmp/ready"
ip netns exec "$c" python3 - "$tmp/ready" <<'PY' &
import socket,sys,pathlib,time
s=socket.socket();s.bind(('192.168.10.2',18081));s.listen();pathlib.Path(sys.argv[1]).write_text('ready');time.sleep(8)
PY
server=$!
for _ in {1..30}; do [[ -f "$tmp/ready" ]] && break; sleep .1; done
ip netns exec "$w" python3 - <<'PY'
import socket
try:
    s=socket.create_connection(('192.168.10.2',18081),2)
except TimeoutError:
    print('PASS: unsolicited WAN-to-LAN TCP blocked')
else:
    s.close();raise SystemExit('FAIL: unsolicited WAN connection succeeded')
PY
kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true;server=''
printf 'PASS: isolated NAT smoke tests; host network unchanged\n'
