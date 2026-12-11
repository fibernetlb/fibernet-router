package main

import (
	"strings"
	"testing"
)

func multiIngressFixture() Config {
	return Config{SourceNATOrderByPosition: true, VRFs: []VRF{{Name: "vrf-isp", Table: 1101}}, Interfaces: []InterfaceState{{Name: "wan", VRF: "vrf-isp"}}, Addresses: []Address{{Interface: "lan", CIDR: "192.0.2.1/24"}, {Interface: "lan2", CIDR: "192.0.3.1/24"}, {Interface: "wan", CIDR: "198.18.0.1/24"}}, Routes: []Route{{Destination: "100.100.0.0/16", Gateway: "192.0.2.2", Interface: "lan", Metric: 100}, {VRF: "vrf-isp", Destination: "0.0.0.0/0", Gateway: "198.18.0.2", Interface: "wan", Metric: 90}}, SourceNATRules: []SourceNATRule{{Name: "Shared fallback", Ingresses: []string{"lan", "lan2"}, Sources: []string{"0.0.0.0/0"}, Destinations: []string{"0.0.0.0/0"}, ASNMatch: ASNMatch{SourceExcludedSubnets: []string{"198.51.100.0/24"}}, RoutingVRF: "vrf-isp", RoutingPriority: 1, Egress: []string{"wan"}, PublicIP: "203.0.113.131"}}}
}
func TestMultiIngressOneRuleAndReturnPaths(t *testing.T) {
	c := multiIngressFixture()
	if err := validate(c); err != nil {
		t.Fatal(err)
	}
	if len(allPolicyRules(c)) != 1 {
		t.Fatal("expanded logical rows")
	}
	returns, _ := vrfPolicyReturns(c, allPolicyRules(c)[0])
	if len(returns) != 3 {
		t.Fatal(returns)
	}
	for _, r := range returns {
		if !containsIngress("", []string{"lan", "lan2"}, r.Interface) {
			t.Fatal(r)
		}
	}
	text := sourceNATNFT(c)
	if strings.Count(text, "counter snat to") != 1 || !strings.Contains(text, `iifname { "lan", "lan2" }`) {
		t.Fatal(text)
	}
	policy := policyNFT(c)
	if !strings.Contains(policy, "100.100.0.0/16") || !strings.Contains(policy, "192.0.3.0/24") {
		t.Fatal(policy)
	}
	// Wildcard selection must never steer source networks without return paths.
	if strings.Contains(policy, "elements = { 0.0.0.0/0 };\n set destinations_") {
		t.Fatal("unbounded source selector", policy)
	}
	rules := compileNATCleanup(c)
	if len(rules) != 2 || rules[0].Ingress != "lan" || rules[1].Ingress != "lan2" {
		t.Fatal(rules)
	}
	for _, iface := range []string{"lan", "lan2"} {
		r, e := resolveTorchScope(c, torchRequest{Interface: iface, MikroTik: true, Scope: &torchScopeRequest{Kind: "source-nat", Name: "Shared fallback"}})
		if e != nil || r.scopeFilter == nil {
			t.Fatal(iface, e)
		}
	}
	if _, err := resolveTorchScope(c, torchRequest{Interface: "wan", MikroTik: true, Scope: &torchScopeRequest{Kind: "source-nat", Name: "Shared fallback"}}); err == nil {
		t.Fatal("provider Torch accepted as client")
	}
}
func TestMultiIngressAvailabilityAndValidation(t *testing.T) {
	c := multiIngressFixture()
	c.Interfaces = append(c.Interfaces, InterfaceState{Name: "lan2", Disabled: true})
	if len(activePolicy(c)) != 1 || strings.Contains(policyNFT(c), `"lan2"`) {
		t.Fatal("offline interface broke remaining clients")
	}
	if inactiveReturnPolicies(c)["Shared fallback"] != "" {
		t.Fatal("whole rule became inactive")
	}
	c = multiIngressFixture()
	c.Addresses = c.Addresses[:1]
	if inactiveReturnPolicies(c)["Shared fallback"] == "" {
		t.Fatal("missing client return path was silently accepted")
	}
	for _, edit := range []func(*SourceNATRule){func(r *SourceNATRule) { r.Ingress = "lan" }, func(r *SourceNATRule) { r.AnyIngress = true }, func(r *SourceNATRule) { r.Ingresses = []string{"lan", "lan"} }, func(r *SourceNATRule) { r.Ingresses = []string{"lan;reboot"} }, func(r *SourceNATRule) { r.Ingresses = []string{"wan"} }} {
		c = multiIngressFixture()
		edit(&c.SourceNATRules[0])
		if validate(c) == nil {
			t.Fatal("invalid ingress selection accepted", c.SourceNATRules[0].Ingresses)
		}
	}
}
func TestKernelMultiIngressSharedFallback(t *testing.T) {
	e := kernelEngine(t)
	for _, n := range []string{"wan", "lan", "lan2"} {
		mustRun(t, cmd("ip", "link", "add", n, "type", "veth", "peer", "name", n+"-peer"))
		for _, v := range []string{n, n + "-peer"} {
			mustRun(t, cmd("ip", "link", "set", v, "up"))
			mustRun(t, cmd("sysctl", "-w", "net.ipv4.conf."+v+".forwarding=0"))
		}
	}
	c := multiIngressFixture()
	high := c.SourceNATRules[0]
	high.Name = "Specific first"
	high.Ingresses = nil
	high.Ingress = "lan"
	high.Sources = []string{"192.0.2.2/32"}
	high.PublicIP = "203.0.113.130"
	c.SourceNATRules = append([]SourceNATRule{high}, c.SourceNATRules...)
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	defs := strings.Split(destinationNATPacketScript, "with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800)) as wan")[0]
	exchange := func(iface, client, public, port string) {
		t.Helper()
		script := defs + "\nsubprocess.run(['ip','neigh','replace','" + client + "','lladdr',P('/sys/class/net','" + iface + "-peer','address').read_text().strip(),'dev','" + iface + "'],check=True)\n" + `with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800))as wan,socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800))as lan:
 wan.bind(('wan-peer',0));lan.bind(('` + iface + `-peer',0))
 for proto in [6,17]:
  send('` + iface + `','` + client + `','198.18.0.2',` + port + `,443,proto)
  receive(wan,'` + public + `','198.18.0.2',` + port + `,443,proto)
  send('wan','198.18.0.2','` + public + `',443,` + port + `,proto,18)
  receive(lan,'198.18.0.2','` + client + `',443,` + port + `,proto)
print('MULTI_CLIENT_TCP_UDP_FORWARD_AND_REVERSE_NAT_PASS')
`
		script = strings.Replace(script, `\nwith`, "\nwith", 1)
		mustRun(t, Command{Args: []string{"python3", "-c", script}})
	}
	exchange("lan", "192.0.2.2", "203.0.113.130", "43000")
	exchange("lan", "192.0.2.3", "203.0.113.131", "43001")
	exchange("lan2", "192.0.3.2", "203.0.113.131", "43002")
	c.SourceNATRules[0].Disabled = true
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	exchange("lan", "192.0.2.2", "203.0.113.131", "43003")
	c.Interfaces = append(c.Interfaces, InterfaceState{Name: "lan2", Disabled: true})
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	c = copyVRFConfig(e.Current)
	exchange("lan", "192.0.2.2", "203.0.113.131", "43004")
	c.Interfaces[len(c.Interfaces)-1].Disabled = false
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	exchange("lan2", "192.0.3.2", "203.0.113.131", "43005")
	c = copyVRFConfig(e.Current)
	c.SourceNATRules[0].Disabled = false
	if _, err := e.apply(c); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	exchange("lan", "192.0.2.2", "203.0.113.130", "43006")
}
