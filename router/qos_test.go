package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQoSValidationAndNATAwarePlan(t *testing.T) {
	p := defaultQoS()
	p.WireOSReturns = []string{"enp130s0f1.2221", "enp130s0f1.2222"}
	p.Enabled = true
	if err := validateQoS(p); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*QoSProfile){func(p *QoSProfile) { p.Provider = `x"; flush ruleset` }, func(p *QoSProfile) { p.Client = p.Provider }, func(p *QoSProfile) { p.PrioritySubnets = []string{"100.100.100.1/22"} }, func(p *QoSProfile) { p.PrioritySubnets = []string{"0.0.0.0/0"} }, func(p *QoSProfile) { p.PrioritySubnets = []string{"2001:db8::/32"} }, func(p *QoSProfile) { p.PriorityMbps = p.DownloadMbps }, func(p *QoSProfile) { p.WireOSReturns = []string{p.Client} }} {
		bad := p
		change(&bad)
		if validateQoS(bad) == nil {
			t.Fatal("invalid QoS accepted", bad)
		}
	}
	nft := qosNFT(p, false)
	for _, token := range []string{"hook prerouting priority -98", "hook forward priority 300", "meta mark 0x50425201", "100.100.100.0/22", "meta priority set 0x71000011", "@wireos_downloads", "timeout 120s", "size 262144"} {
		if !strings.Contains(nft, token) {
			t.Fatal("missing classifier", token)
		}
	}
	for _, forbidden := range []string{"meta mark set", "ct mark set", "snat ", "dnat ", "flush ruleset", "drop"} {
		if strings.Contains(nft, forbidden) {
			t.Fatal("QoS changes routing or NAT", forbidden)
		}
	}
	commands := qosCommands(p, true)
	text := ""
	for _, command := range commands {
		text += strings.Join(command.Args, " ") + "\n"
	}
	if !strings.Contains(text, "htb default 0") || !strings.Contains(text, "rate 97500kbit ceil 195mbit") || !strings.Contains(text, "prio 0") || strings.Contains(text, "3565 root") {
		t.Fatal(text)
	}
	p.Enabled = false
	if qosNFT(p, false) != "" || qosNFT(p, true) != "delete table inet fiber_qos\n" || len(qosCommands(p, true)) != 0 {
		t.Fatal("disabled profile changes unrelated rules")
	}
}
func TestQoSApplyRollbackAndRevision(t *testing.T) {
	dir := t.TempDir()
	owned := false
	table := false
	failOnce := true
	commands := []string{}
	e := &Engine{Dir: dir, Run: func(c Command) (string, error) {
		args := strings.Join(c.Args, " ")
		commands = append(commands, args)
		if args == "nft -j list tables" {
			if table {
				return `{"nftables":[{"table":{"family":"inet","name":"fiber_qos"}}]}`, nil
			}
			return `{"nftables":[]}`, nil
		}
		if args == "nft -j -t list table inet fiber_qos" {
			return `{"nftables":[{"table":{"family":"inet","name":"fiber_qos","comment":"Managed by FIBER QoS"}}]}`, nil
		}
		if strings.HasPrefix(args, "ip -j link") {
			return `[{"flags":["UP"]}]`, nil
		}
		if strings.HasPrefix(args, "tc -j qdisc") {
			if owned {
				return `[{"kind":"htb","handle":"7100:","root":true}]`, nil
			}
			return `[{"kind":"noqueue","handle":"0:","root":true}]`, nil
		}
		if strings.Contains(args, "qdisc add") {
			owned = true
		}
		if strings.Contains(args, "qdisc del") {
			owned = false
		}
		if args == "nft -f -" {
			if strings.Contains(c.Input, "table inet fiber_qos {") && failOnce {
				failOnce = false
				return "", errors.New("injected apply failure")
			}
			table = strings.Contains(c.Input, "table inet fiber_qos {")
		}
		return `[]`, nil
	}}
	s := &Server{Engine: e}
	_, raw, _ := s.loadQoS()
	p := defaultQoS()
	p.Enabled = true
	apply := func(revision string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{"revision": revision, "config": p})
		w := httptest.NewRecorder()
		s.qosAPI(w, httptest.NewRequest("POST", "/api/qos", strings.NewReader(string(body))))
		return w
	}
	if w := apply("stale"); w.Code != 409 || len(commands) != 0 {
		t.Fatal("stale update changed queues", w.Code)
	}
	if w := apply(settingsRevision(raw)); w.Code != 400 || table {
		t.Fatal("failed apply not rolled back", w.Code, owned, table)
	}
	if _, err := os.Stat(filepath.Join(dir, "qos.json")); !os.IsNotExist(err) {
		t.Fatal("failed profile persisted")
	}
	if w := apply(settingsRevision(raw)); w.Code != 200 || !owned || !table {
		t.Fatal("apply failed", w.Code, w.Body.String())
	}
	info, err := os.Stat(filepath.Join(dir, "qos.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("settings permissions", err)
	}
	restored, _, err := s.loadQoS()
	if err != nil || !restored.Enabled {
		t.Fatal("settings did not survive reload")
	}
	owned = false
	table = false
	s.restoreQoS()
	if !owned || !table {
		t.Fatal("boot restore did not restore queues and classifier")
	}
	s.Demo = true
	if w := apply(settingsRevision(raw)); w.Code != 403 {
		t.Fatal("demo changed queues")
	}
}
func TestQoSForeignQueuePreserved(t *testing.T) {
	commands := 0
	s := &Server{Engine: &Engine{Run: func(c Command) (string, error) {
		commands++
		return `[{"kind":"cake","handle":"8001:","root":true}]`, nil
	}}}
	if _, err := s.qosRoot("lan0"); err == nil || commands != 1 {
		t.Fatal("foreign queue accepted")
	}
}

// Opt in only: all qdiscs, NAT and generated traffic stay in fresh namespaces.
func TestQoSKernelNATPriorityAndBorrowing(t *testing.T) {
	if os.Getenv("NATDECK_QOS_KERNEL_TEST") != "1" {
		t.Skip("isolated kernel test disabled")
	}
	suffix := fmt.Sprint(os.Getpid())
	router := "ndq-r-" + suffix
	client := "ndq-c-" + suffix
	wan := "ndq-w-" + suffix
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
		return string(out)
	}
	for _, ns := range []string{router, client, wan} {
		run("ip", "netns", "add", ns)
		defer exec.Command("ip", "netns", "del", ns).Run()
		run("ip", "-n", ns, "link", "set", "lo", "up")
	}
	nsRun := func(ns string, args ...string) string {
		if !strings.HasPrefix(ns, "ndq-") {
			t.Fatal("refusing non-test namespace", ns)
		}
		return run(append([]string{"ip", "netns", "exec", ns}, args...)...)
	}
	for _, link := range []struct{ dev, peer, ns, addr, peerAddr string }{{"lan0", "lc0", client, "100.100.0.1/16", "100.100.100.7/16"}, {"wan0", "wc0", wan, "203.0.113.1/24", "203.0.113.2/24"}, {"other0", "wo0", wan, "198.51.100.1/24", "198.51.100.2/24"}} {
		run("ip", "-n", router, "link", "add", link.dev, "type", "veth", "peer", "name", link.peer)
		run("ip", "-n", router, "link", "set", link.peer, "netns", link.ns)
		for _, item := range []struct{ ns, dev, addr string }{{router, link.dev, link.addr}, {link.ns, link.peer, link.peerAddr}} {
			run("ip", "-n", item.ns, "addr", "add", item.addr, "dev", item.dev)
			run("ip", "-n", item.ns, "link", "set", item.dev, "up")
		}
	}
	run("ip", "-n", client, "addr", "add", "100.100.104.7/16", "dev", "lc0")
	run("ip", "-n", client, "route", "add", "default", "via", "100.100.0.1")
	nsRun(router, "sysctl", "-qw", "net.ipv4.ip_forward=1")
	runner := func(c Command) (string, error) {
		command := exec.Command("ip", append([]string{"netns", "exec", router}, c.Args...)...)
		command.Stdin = strings.NewReader(c.Input)
		out, err := command.CombinedOutput()
		if err != nil {
			return string(out), fmt.Errorf("%v: %w: %s", c.Args, err, out)
		}
		return string(out), nil
	}
	if out, err := runner(Command{Args: []string{"nft", "-f", "-"}, Input: "table ip test_nat {\n chain source { type nat hook postrouting priority srcnat; ip saddr 100.100.0.0/16 oifname \"wan0\" masquerade; ip saddr 100.100.0.0/16 oifname \"other0\" masquerade; }\n}\n"}); err != nil {
		t.Fatal(err, out)
	}
	p := defaultQoS()
	p.Enabled = true
	p.Provider = "wan0"
	p.Client = "lan0"
	p.WireOSReturns = []string{"other0"}
	p.DownloadMbps = 20
	p.PriorityMbps = 18
	p.PurchasedMbps = 20
	s := &Server{Engine: &Engine{Dir: t.TempDir(), Run: runner}}
	if err := s.configureQoS(p); err != nil {
		t.Fatal(err)
	}
	s.QoS = &qosMonitor{Profile: p}
	s.observeQoS(Metrics{At: time.Unix(1800000000, 0), Interfaces: []InterfaceMetric{{Name: "wan0", Index: 1, RxBytes: 0}}})
	s.observeQoS(Metrics{At: time.Unix(1800000002, 0), Interfaces: []InterfaceMetric{{Name: "wan0", Index: 1, RxBytes: 4250000}}})
	if !s.QoS.PriorityActive {
		t.Fatal("priority mode did not engage")
	}

	serverCode := `import socket,threading,time
def send(s,addr):
 end=time.monotonic()+7
 while time.monotonic()<end:
  for i in range(100):s.sendto(b'x'*1200,addr)
  time.sleep(.0005)
def serve(ip):
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((ip,5209))
 while True:
  data,addr=s.recvfrom(2000);threading.Thread(target=send,args=(s,addr),daemon=True).start()
threading.Thread(target=serve,args=('203.0.113.2',),daemon=True).start()
def tcpserve():
 s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('203.0.113.2',5300));s.listen()
 while True:
  c,a=s.accept();c.recv(100);c.sendall(b'x'*1000);c.close()
threading.Thread(target=tcpserve,daemon=True).start()
serve('198.51.100.2')`
	server := exec.Command("ip", "netns", "exec", wan, "python3", "-u", "-c", serverCode)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { server.Process.Kill(); server.Wait() }()
	time.Sleep(200 * time.Millisecond)
	clientCode := `import socket,time,json,select,sys
ips=sys.argv[1].split(',');target=sys.argv[2];socks=[];counts={ip:0 for ip in ips}
for ip in ips:
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,1048576);s.bind((ip,0));s.sendto(b'go',(target,5209));socks.append(s)
start=time.monotonic()
while time.monotonic()-start<4:
 ready,_,_=select.select(socks,[],[],.1)
 for s in ready:counts[s.getsockname()[0]]+=len(s.recv(2000))
print(json.dumps({ip:count*8/(time.monotonic()-start)/1000000 for ip,count in counts.items()}))`
	measure := func(ips, target string) map[string]float64 {
		out := nsRun(client, "python3", "-c", clientCode, ips, target)
		var rates map[string]float64
		if json.Unmarshal([]byte(out), &rates) != nil {
			t.Fatal(out)
		}
		return rates
	}
	rate := measure("100.100.100.7,100.100.104.7", "203.0.113.2")
	high, normal := rate["100.100.100.7"], rate["100.100.104.7"]
	if high < normal*3 || normal <= .1 || high+normal > 23 {
		t.Fatal("priority or shared limit failed", rate)
	}
	t.Log("NAT priority download Mbps", rate)
	// Let previous generators and their queue backlog expire before borrowing.
	time.Sleep(4 * time.Second)
	rate = measure("100.100.104.7", "203.0.113.2")
	if rate["100.100.104.7"] < 10 {
		t.Fatal("unused priority capacity cannot be borrowed", rate)
	}
	t.Log("normal-only borrowing Mbps", rate)
	before := nsRun(router, "tc", "-j", "-s", "class", "show", "dev", "lan0")
	time.Sleep(4 * time.Second)
	before = nsRun(router, "tc", "-j", "-s", "class", "show", "dev", "lan0")
	other := measure("100.100.100.7", "198.51.100.2")
	after := nsRun(router, "tc", "-j", "-s", "class", "show", "dev", "lan0")
	var err error
	a, parseErr := qosClassCounters(before)
	if parseErr != nil {
		t.Fatal(parseErr, before)
	}
	b, parseErr := qosClassCounters(after)
	if parseErr != nil {
		t.Fatal(parseErr, after)
	}
	for i := range a {
		if a[i].Bytes != b[i].Bytes {
			t.Fatal("other provider entered OGERO tree", before, after)
		}
	}
	if other["100.100.100.7"] < 25 {
		t.Fatal("other provider was capped", other)
	}
	t.Log("other provider bypass Mbps", other)
	// Remember a real reverse-NAT TCP download exactly where WireOS selects it.
	tracking := "table inet qos_test_flow {\n chain remember { type filter hook prerouting priority -99; iifname \"wan0\" meta l4proto tcp meta mark set 0x50425201; }\n chain untracked_return { type filter hook prerouting priority -300; iifname \"other0\" ip saddr 203.0.113.2 meta l4proto tcp notrack; }\n}\n"
	if _, err := runner(Command{Args: []string{"nft", "-f", "-"}, Input: tracking}); err != nil {
		t.Fatal(err)
	}
	nsRun(client, "python3", "-c", `import socket;s=socket.socket();s.bind(('100.100.100.7',42001));s.connect(('203.0.113.2',5300));s.sendall(b'go');assert len(s.recv(2000))>0;s.close()`)
	remembered := nsRun(router, "nft", "-j", "list", "set", "inet", "fiber_qos", "wireos_downloads")
	if !strings.Contains(remembered, "100.100.100.7") {
		t.Fatal("private NAT destination not remembered for WireOS", remembered)
	}
	before = nsRun(router, "tc", "-j", "-s", "class", "show", "dev", "lan0")
	var links []struct{ Address string }
	json.Unmarshal([]byte(nsRun(router, "ip", "-j", "link", "show", "dev", "other0")), &links)
	inject := `import socket,struct,sys
def checksum(b):
 if len(b)%2:b+=b'\0'
 n=sum(struct.unpack('!%dH'%(len(b)//2),b));n=(n>>16)+(n&65535);n+=(n>>16);return (~n)&65535
src=socket.inet_aton('203.0.113.2');dst=socket.inet_aton('100.100.100.7');payload=b'x'*768
tcp=struct.pack('!HHLLBBHHH',5300,42001,7,1,80,16,1024,0,0)
tcp=tcp[:16]+struct.pack('!H',checksum(src+dst+struct.pack('!BBH',0,6,len(tcp)+len(payload))+tcp+payload))+tcp[18:]
ip=struct.pack('!BBHHHBBH4s4s',69,0,20+len(tcp)+len(payload),1,0,64,6,0,src,dst);ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW);s.bind(('wo0',0));mac=bytes.fromhex(sys.argv[1].replace(':',''));packet=mac+s.getsockname()[4]+b'\x08\x00'+ip+tcp+payload
for i in range(100):s.send(packet)`
	nsRun(wan, "python3", "-c", inject, links[0].Address)
	time.Sleep(time.Second)
	after = nsRun(router, "tc", "-j", "-s", "class", "show", "dev", "lan0")
	a, err = qosClassCounters(before)
	if err != nil {
		t.Fatal(err, before)
	}
	b, err = qosClassCounters(after)
	if err != nil {
		t.Fatal(err, after)
	}
	delta := uint64(0)
	for i := range a {
		if a[i].Handle == "7100:11" {
			delta = b[i].Bytes - a[i].Bytes
		}
	}
	if delta < 70000 {
		t.Fatal("WireOS return was not classified for priority NAT client", delta, before, after)
	}
	t.Log("WireOS return priority bytes", delta)
	p.Enabled = false
	if err := s.configureQoS(p); err != nil {
		t.Fatal(err)
	}
	root, err := s.qosRoot("lan0")
	if err != nil || root != "owned" {
		t.Fatal("disable removed the shared transmit queue", root, err)
	}
	if exists, err := s.qosTableExists(); err != nil || exists {
		t.Fatal("disabled classifier still installed", exists, err)
	}
	rate = measure("100.100.104.7", "203.0.113.2")
	if rate["100.100.104.7"] < 25 {
		t.Fatal("disabled QoS still capped NAT traffic", rate)
	}
	t.Log("disabled QoS fresh NAT download Mbps", rate)
	p.Enabled = true
	if err := s.configureQoS(p); err != nil {
		t.Fatal("re-enable failed", err)
	}
	// A single profile can prioritize multiple independent entries after NAT.
	p.PrioritySubnets = nil
	p.PriorityRules = []QoSPriorityRule{
		{Name: "TCP service", TransportMatch: TransportMatch{Protocol: "tcp,udp", SourcePorts: "42003", DestinationPorts: "5300"}, ASNMatch: ASNMatch{SourceStaticSubnets: []string{"100.100.100.7/32"}, DestinationStaticSubnets: []string{"203.0.113.2/32"}}},
		{Name: "Other protocol", TransportMatch: TransportMatch{Protocol: "icmp"}},
	}
	if err := s.configureQoS(p); err != nil {
		t.Fatal("multiple-entry classifier rejected by kernel", err)
	}
	nsRun(client, "python3", "-c", `import socket;s=socket.socket();s.bind(('100.100.100.7',42003));s.connect(('203.0.113.2',5300));s.sendall(b'go');assert len(s.recv(2000))>0;s.close()`)
	counters := nsRun(router, "nft", "-j", "list", "chain", "inet", "fiber_qos", "classify")
	var nftDoc struct {
		Nftables []struct {
			Rule struct {
				Comment string
				Expr    []struct{ Counter *struct{ Packets uint64 } }
			}
		}
	}
	if err := json.Unmarshal([]byte(counters), &nftDoc); err != nil {
		t.Fatal(err)
	}
	hits := uint64(0)
	for _, row := range nftDoc.Nftables {
		if strings.Contains(row.Rule.Comment, "TCP service") {
			for _, e := range row.Rule.Expr {
				if e.Counter != nil {
					hits += e.Counter.Packets
				}
			}
		}
	}
	if hits == 0 {
		t.Fatal("combined client, remote and original ports failed after NAT", counters)
	}
	t.Log("multi-entry reverse-NAT service priority packets", hits)
	// All following changes execute inside the fresh ndq-r-PID namespace.
	nsRun(router, "ip", "link", "add", "vrf-test", "type", "vrf", "table", "1101")
	nsRun(router, "ip", "link", "set", "vrf-test", "up")
	nsRun(router, "ip", "link", "set", "wan0", "master", "vrf-test")
	nsRun(router, "ip", "route", "add", "table", "1101", "100.100.0.0/16", "dev", "lan0")
	nsRun(router, "ip", "rule", "add", "priority", "100", "iif", "lan0", "lookup", "1101")
	p.PriorityRules = nil
	p.PrioritySubnets = []string{"100.100.100.0/22"}
	if err := s.configureQoS(p); err != nil {
		t.Fatal(err)
	}
	rate = measure("100.100.100.7", "203.0.113.2")
	if rate["100.100.100.7"] > 23 || rate["100.100.100.7"] < 1 {
		t.Fatal("VRF provider bypassed default cap", rate)
	}
	t.Log("VRF provider default cap Mbps", rate)
	first := qosTrafficFixture()
	first.Provider = "wan0"
	first.Client = "lan0"
	first.WireOSReturns = nil
	first.Protocol = "udp"
	first.SourcePorts = ""
	first.DestinationPorts = "5209"
	first.DestinationStaticSubnets = []string{"203.0.113.2/32"}
	first.MaximumMbps = 5
	first.TotalMbps = 20
	first.ActivationPercent = 80
	second := first
	second.ID = 2
	second.Name = "Second provider"
	second.Provider = "other0"
	second.DestinationStaticSubnets = []string{"198.51.100.2/32"}
	second.MaximumMbps = 8
	second.TotalMbps = 8
	tcpRule := first
	tcpRule.ID = 3
	tcpRule.Name = "WireOS TCP"
	tcpRule.Protocol = "tcp"
	tcpRule.SourcePorts = "42004"
	tcpRule.DestinationPorts = "5300"
	tcpRule.WireOSReturns = []string{"other0"}
	tcpRule.MaximumMbps = 3
	rows := []QoSTrafficRule{first, second, tcpRule}
	if err := s.configureQoSTrafficRules(rows, nil); err != nil {
		t.Fatal("independent rules rejected", err)
	}
	time.Sleep(4 * time.Second) // expire the earlier UDP generator before measuring this rule
	rate = measure("100.100.100.7", "203.0.113.2")
	if rate["100.100.100.7"] > 6.5 || rate["100.100.100.7"] < 2 {
		t.Fatal("first cap failed", rate)
	}
	t.Log("first provider independent limit Mbps", rate)
	rate = measure("100.100.100.7", "198.51.100.2")
	if rate["100.100.100.7"] > 9.5 || rate["100.100.100.7"] < 4 {
		t.Fatal("second cap failed", rate)
	}
	t.Log("second provider independent limit Mbps", rate)
	nsRun(client, "python3", "-c", `import socket;s=socket.socket();s.bind(('100.100.100.7',42004));s.connect(('203.0.113.2',5300));s.sendall(b'go');assert len(s.recv(2000))>0;s.close()`)
	nsRun(wan, "python3", "-c", strings.ReplaceAll(inject, "42001", "42004"), links[0].Address)
	time.Sleep(time.Second)
	stats, err := qosClassCounters(nsRun(router, "tc", "-s", "class", "show", "dev", "lan0"))
	if err != nil {
		t.Fatal(err)
	}
	wireBytes := uint64(0)
	for _, stat := range stats {
		if stat.Handle == qosRuleClass(tcpRule) {
			wireBytes = stat.Bytes
		}
	}
	if wireBytes < 70000 {
		t.Fatal("WireOS rule missed NAT return", wireBytes)
	}
	t.Log("independent WireOS rule bytes", wireBytes)
	disabled := append([]QoSTrafficRule(nil), rows...)
	for i := range disabled {
		disabled[i].Disabled = true
	}
	if err := s.configureQoSTrafficRules(disabled, rows); err != nil {
		t.Fatal(err)
	}
	if root, err := s.qosRoot("lan0"); err != nil || root != "owned" {
		t.Fatal("disable removed shared root", root, err)
	}
	// Unified rules share one actual provider ceiling, including unmatched clients.
	nsRun(client, "ip", "addr", "add", "100.100.108.7/16", "dev", "lc0")
	ua := first
	ua.ID = 11
	ua.Name = "Priority A"
	ua.TotalMbps = 20
	ua.MaximumMbps = 0
	ua.MinimumMbps = .001
	ua.Priority = 4
	ua.ActivationPercent = 80
	ua.SourceStaticSubnets = []string{"100.100.100.7/32"}
	ub := ua
	ub.ID = 12
	ub.Name = "Priority B"
	ub.ActivationPercent = 95
	ub.SourceStaticSubnets = []string{"100.100.104.7/32"}
	unified := []QoSTrafficRule{ua, ub}
	if err := s.configureQoSTrafficRules(unified, disabled); err != nil {
		t.Fatal(err)
	}
	s.resetQoSRuleMonitor(unified)
	time.Sleep(4 * time.Second)
	rate = measure("100.100.100.7,100.100.104.7,100.100.108.7", "203.0.113.2")
	sum := rate["100.100.100.7"] + rate["100.100.104.7"] + rate["100.100.108.7"]
	if sum > 23 || sum < 12 || rate["100.100.108.7"] < 1 {
		t.Fatal("unmatched traffic bypassed shared ceiling", rate)
	}
	t.Log("unified normal shared 20 Mbps including fallback", rate)
	s.observeQoSRuleBudgets(Metrics{At: time.Unix(1900000000, 0), Interfaces: []InterfaceMetric{{Name: "wan0", Index: 1, RxBytes: 0}}})
	s.observeQoSRuleBudgets(Metrics{At: time.Unix(1900000002, 0), Interfaces: []InterfaceMetric{{Name: "wan0", Index: 1, RxBytes: 4250000}}})
	if !s.QoSRuleMonitor.Active[11] || s.QoSRuleMonitor.Active[12] {
		t.Fatal("individual activation thresholds ignored")
	}
	time.Sleep(4 * time.Second)
	rate = measure("100.100.100.7,100.100.104.7", "203.0.113.2")
	if rate["100.100.100.7"] < rate["100.100.104.7"]*3 || rate["100.100.104.7"] < .1 {
		t.Fatal("unified active rule did not get priority", rate)
	}
	t.Log("unified one active rule priority Mbps", rate)
	s.observeQoSRuleBudgets(Metrics{At: time.Unix(1900000004, 0), Interfaces: []InterfaceMetric{{Name: "wan0", Index: 1, RxBytes: 9150000}}})
	if !s.QoSRuleMonitor.Active[12] {
		t.Fatal("second threshold not activated")
	}
	time.Sleep(4 * time.Second)
	rate = measure("100.100.100.7,100.100.104.7", "203.0.113.2")
	if rate["100.100.100.7"] < 4 || rate["100.100.104.7"] < 4 || rate["100.100.100.7"]+rate["100.100.104.7"] > 23 {
		t.Fatal("two active rules failed to share ceiling", rate)
	}
	t.Log("unified both highest priority Mbps", rate)
	for i := range unified {
		unified[i].Disabled = true
	}
	if err := s.configureQoSTrafficRules(unified, []QoSTrafficRule{ua, ub}); err != nil {
		t.Fatal(err)
	}
	if root, err := s.qosRoot("lan0"); err != nil || root != "owned" {
		t.Fatal("unified disable removed shared root", root, err)
	}

}
