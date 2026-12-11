package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestKernelFirewallDNSRefreshPackets(t *testing.T) {
	e := kernelEngine(t)
	for _, name := range []string{"lan", "wan"} {
		mustRun(t, cmd("ip", "link", "add", name, "type", "veth", "peer", "name", name+"-peer"))
		for _, dev := range []string{name, name + "-peer"} {
			mustRun(t, cmd("ip", "link", "set", dev, "up"))
		}
	}
	r := dnsFixture()
	c := Config{Addresses: []Address{{Interface: "lan", CIDR: "192.0.2.1/24"}, {Interface: "wan", CIDR: "198.18.0.1/24"}}, FirewallRules: []FirewallRule{r}, QUICLearning: &QUICLearning{Interfaces: []string{"lan"}, TTLSeconds: 3600}}
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	mustRun(t, cmd("sysctl", "-w", "net.ipv4.ip_forward=1"))
	for _, dev := range []string{"lan-peer", "wan-peer"} {
		mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf."+dev+".forwarding=0"))
	}
	prefix := strings.Split(destinationNATPacketScript, "with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800)) as wan")[0]
	prefix = strings.Replace(prefix, "P=pathlib.Path", "import json\nP=pathlib.Path\ndef macaddr(iface):return json.loads(subprocess.check_output(['ip','-j','link','show',iface],text=True))[0]['address']", 1)
	prefix = strings.ReplaceAll(prefix, "P('/sys/class/net',iface+'-peer','address').read_text().strip()", "macaddr(iface+'-peer')")
	prefix = strings.ReplaceAll(prefix, "P('/sys/class/net',iface,'address').read_text().strip()", "macaddr(iface)")
	cases := func(oldDrop, newDrop string) {
		script := fmt.Sprintf(`
for ip in ['198.18.0.2','198.18.0.3','198.18.0.4']:
 subprocess.check_call(['ip','neigh','replace',ip,'lladdr',macaddr('wan-peer'),'nud','permanent','dev','wan'])
cases=[('198.18.0.2',%s),('198.18.0.3',True),('198.18.0.4',%s)]
with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800)) as capture:
 capture.bind(('wan-peer',0))
 for i,(dst,drop) in enumerate(cases):
  sp=47000+i;send('lan','192.0.2.2',dst,sp,443,17)
  if not drop:receive(capture,'192.0.2.2',dst,sp,443,17);continue
  end=time.monotonic()+.25
  while time.monotonic()<end:
   if not select.select([capture],[],[],.05)[0]:continue
   frame=capture.recv(65536)
   if len(frame)<42 or frame[12:14]!=b'\x08\x00':continue
   ip=frame[14:];off=(ip[0]&15)*4
   if ip[9]==17 and socket.inet_ntoa(ip[12:16])=='192.0.2.2' and socket.inet_ntoa(ip[16:20])==dst and struct.unpack('!HH',ip[off:off+4])==(sp,443):raise AssertionError(('blocked packet passed',dst))
print('PASS DNS/static packet matches')
`, oldDrop, newDrop)
		t.Log(mustRun(t, Command{Args: []string{"python3", "-c", prefix + script}}))
	}
	cases("True", "False")
	// Neither counters nor unrelated learned client/destination tuples may reset.
	mustRun(t, Command{Args: []string{"nft", "-f", "-"}, Input: "add element inet natdeck_guard quic_learned { 192.0.2.9 . 198.18.0.9 timeout 1h }\n"})
	before := mustRun(t, cmd("nft", "list", "chain", "inet", guardTableName, "forward"))
	next := c
	next.FirewallRules = copyFirewallRules(c.FirewallRules)
	next.FirewallRules[0].DNSAddresses["pi.fibernetlb.net"] = []string{"198.18.0.4/32"}
	m := &firewallDNSManager{server: &Server{Engine: e}, apply: func(_ context.Context, wire string) error {
		_, err := execute(Command{Args: []string{"nft", "-f", "-"}, Input: wire})
		return err
	}}
	if err := m.commit(context.Background(), c.FirewallRules, map[string]firewallDNSRecord{"pi.fibernetlb.net": {Addresses: []string{"198.18.0.4/32"}}}); err != nil {
		t.Fatal(err)
	}
	if got := mustRun(t, cmd("nft", "list", "chain", "inet", guardTableName, "forward")); got != before {
		t.Fatal("counter/rule changed", before, got)
	}
	if got := mustRun(t, cmd("nft", "list", "set", "inet", guardTableName, "quic_learned")); !strings.Contains(got, "192.0.2.9 . 198.18.0.9") {
		t.Fatal("learning lost")
	}
	cases("False", "True")
}
