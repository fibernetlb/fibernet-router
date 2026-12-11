package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func smartFixture() SmartQoSConfig {
	p := defaultSmartQoS()
	p.Enabled = true
	p.Provider = "wan0"
	p.Client = "lan0"
	p.WireOSReturns = nil
	p.PurchasedMbps = 20
	p.ShaperMbps = 20
	a := QoSPriorityRule{Name: "Priority subnet", Priority: 2}
	a.SourceStaticSubnets = []string{"100.100.100.0/22"}
	b := QoSPriorityRule{Name: "ICMP"}
	b.Protocol = "icmp"
	p.Rules = []QoSPriorityRule{a, b}
	return p
}
func TestSmartQoSPlanAndValidation(t *testing.T) {
	p := smartFixture()
	if err := validateSmartQoS(p); err != nil {
		t.Fatal(err)
	}
	text := smartNFT(p, "vrf-test", false)
	for _, want := range []string{"iifname { \"wan0\", \"vrf-test\" }", "ip daddr { 100.100.100.0/22 }", "meta l4proto icmp", "0x78010001", "0x78010008"} {
		if !strings.Contains(text, want) {
			t.Fatal("missing", want, text)
		}
	}
	for _, bad := range []float64{0, 21} {
		p.ShaperMbps = bad
		if validateSmartQoS(p) == nil {
			t.Fatal("bad rate accepted")
		}
	}
	p = smartFixture()
	for _, c := range smartCommands(p) {
		v := strings.Join(c.Args, " ")
		if strings.Contains(v, "qdisc del") || strings.Contains(v, " root ") {
			t.Fatal("shared root changed", v)
		}
	}
}
func TestSmartQoSKernelPriorityBorrowingAndDisable(t *testing.T) {
	if os.Getenv("NATDECK_SMART_KERNEL_TEST") != "1" {
		t.Skip("isolated kernel test disabled")
	}
	suffix := fmt.Sprint(os.Getpid())
	router := "nds-r-" + suffix
	client := "nds-c-" + suffix
	wan := "nds-w-" + suffix
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
		return string(out)
	}
	for _, ns := range []string{router, client, wan} {
		run("ip", "netns", "add", ns)
		defer exec.Command("ip", "netns", "del", ns).Run()
		run("ip", "-n", ns, "link", "set", "lo", "up")
	}
	nsRun := func(ns string, args ...string) string {
		if !strings.HasPrefix(ns, "nds-") {
			t.Fatal("refusing live namespace")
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
	nsRun(client, "ip", "addr", "add", "100.100.104.7/16", "dev", "lc0")
	nsRun(client, "ip", "route", "add", "default", "via", "100.100.0.1")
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
	_, err := runner(Command{Args: []string{"nft", "-f", "-"}, Input: "table ip test_nat { chain source { type nat hook postrouting priority srcnat; ip saddr 100.100.0.0/16 masquerade; }\n}\n"})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Engine: &Engine{Dir: t.TempDir(), Run: runner}}
	p := smartFixture()
	old := p
	old.Enabled = false
	if err = s.configureSmartQoS(p, old); err != nil {
		t.Fatal(err)
	}
	t.Log("qdisc JSON", nsRun(router, "tc", "-j", "qdisc", "show", "dev", "lan0"))
	serverCode := `import socket,threading,time
def serve(ip):
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((ip,5209))
 def send(addr):
  end=time.monotonic()+4
  while time.monotonic()<end:
   for i in range(50):s.sendto(b'x'*1200,addr)
   time.sleep(.001)
 while True:
  data,addr=s.recvfrom(2000);threading.Thread(target=send,args=(addr,),daemon=True).start()
threading.Thread(target=serve,args=('203.0.113.2',),daemon=True).start()
serve('198.51.100.2')`
	server := exec.Command("ip", "netns", "exec", wan, "python3", "-u", "-c", serverCode)
	if err = server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { server.Process.Kill(); server.Wait() }()
	time.Sleep(200 * time.Millisecond)
	clientCode := `import socket,time,json,select,sys
ips=sys.argv[1].split(',');target=sys.argv[2];socks=[];counts={ip:0 for ip in ips}
for ip in ips:
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,1048576);s.bind((ip,0));s.sendto(b'go',(target,5209));socks.append(s)
start=time.monotonic()
while time.monotonic()-start<3:
 ready,_,_=select.select(socks,[],[],.05)
 for s in ready:counts[s.getsockname()[0]]+=len(s.recv(2000))
print(json.dumps({ip:count*8/(time.monotonic()-start)/1e6 for ip,count in counts.items()}))`
	measure := func(ips, target string) map[string]float64 {
		var rates map[string]float64
		out := nsRun(client, "python3", "-c", clientCode, ips, target)
		if json.Unmarshal([]byte(out), &rates) != nil {
			t.Fatal(out)
		}
		return rates
	}
	rates := measure("100.100.100.7,100.100.104.7", "203.0.113.2")
	if rates["100.100.100.7"] < 17 || rates["100.100.104.7"] > 1 || rates["100.100.100.7"]+rates["100.100.104.7"] > 23 {
		t.Fatal("strict priority failed", rates)
	}
	t.Log("priority under load Mbps", rates)
	ping := exec.Command("ip", "netns", "exec", client, "ping", "-I", "100.100.104.7", "-c", "15", "-i", "0.05", "-W", "1", "203.0.113.2")
	out, err := ping.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "0% packet loss") {
		t.Fatal("ICMP under priority load", err, string(out))
	}
	t.Log("ICMP during priority load", string(out))
	time.Sleep(2 * time.Second)
	rates = measure("100.100.104.7", "203.0.113.2")
	if rates["100.100.104.7"] < 17 || rates["100.100.104.7"] > 23 {
		t.Fatal("normal traffic cannot borrow full queue", rates)
	}
	t.Log("normal-only Mbps", rates)
	time.Sleep(2 * time.Second)
	rates = measure("100.100.104.7", "198.51.100.2")
	if rates["100.100.104.7"] < 30 {
		t.Fatal("other provider capped", rates)
	}
	t.Log("other provider bypass Mbps", rates)
	time.Sleep(2 * time.Second)
	second := p
	second.ProfileID = 1
	second.Name = "Second provider"
	second.Provider = "other0"
	second.ShaperMbps = 8
	second.PurchasedMbps = 8
	offSecond := second
	offSecond.Enabled = false
	if err = s.saveSmartProfile(p); err != nil {
		t.Fatal(err)
	}
	if err = saveTelemetryJSON(filepath.Join(s.Engine.Dir, "qos-smart-profiles.json"), []SmartQoSConfig{offSecond}); err != nil {
		t.Fatal(err)
	}
	if err = s.configureSmartQoS(second, offSecond); err != nil {
		t.Fatal("enable independent second budget", err)
	}
	if err = s.saveSmartProfile(second); err != nil {
		t.Fatal(err)
	}
	rates = measure("100.100.104.7", "198.51.100.2")
	if rates["100.100.104.7"] < 6 || rates["100.100.104.7"] > 10 {
		t.Fatal("second provider budget", rates)
	}
	t.Log("second provider own 8 Mbps budget", rates)
	time.Sleep(2 * time.Second)
	rates = measure("100.100.104.7", "203.0.113.2")
	if rates["100.100.104.7"] < 17 || rates["100.100.104.7"] > 23 {
		t.Fatal("first provider budget changed", rates)
	}
	t.Log("first provider keeps 20 Mbps budget", rates)
	time.Sleep(2 * time.Second)
	if err = s.configureSmartQoS(old, p); err != nil {
		t.Fatal("disable", err)
	}
	if err = s.saveSmartProfile(old); err != nil {
		t.Fatal(err)
	}
	if root, err := s.qosRoot(p.Client); err != nil || root != "owned" {
		t.Fatal("shared root removed", err)
	}
	rates = measure("100.100.104.7", "203.0.113.2")
	if rates["100.100.104.7"] < 30 {
		t.Fatal("disabled queue still caps", rates)
	}
	t.Log("disabled Mbps", rates)
	rates = measure("100.100.104.7", "198.51.100.2")
	if rates["100.100.104.7"] < 6 || rates["100.100.104.7"] > 10 {
		t.Fatal("disabling first disturbed second provider", rates)
	}
	t.Log("second provider remains capped after first disabled", rates)

	if err = s.configureSmartQoS(p, old); err != nil {
		t.Fatal("reenable", err)
	}
	if err = s.configureSmartQoS(p, p); err != nil {
		t.Fatal("restart restore", err)
	}
	if err = s.configureSmartQoS(old, p); err != nil {
		t.Fatal(err)
	}
	failed := false
	s.Engine.Run = func(c Command) (string, error) {
		if !failed && strings.Contains(strings.Join(c.Args, " "), "pref 58002 handle 2 basic") {
			failed = true
			return "", fmt.Errorf("injected filter failure")
		}
		return runner(c)
	}
	if err = s.configureSmartQoS(p, old); err == nil || !failed {
		t.Fatal("injected failure not exercised")
	}
	if out := nsRun(router, "tc", "class", "show", "dev", "lan0", "parent", qosHandle); strings.Contains(out, smartClass) {
		t.Fatal("failed apply left class", out)
	}
	if out := nsRun(router, "tc", "filter", "show", "dev", "lan0", "parent", qosHandle); strings.Contains(out, "58001") || strings.Contains(out, "58002") {
		t.Fatal("failed apply left filter", out)
	}
	if root, e := s.qosRoot(p.Client); e != nil || root != "owned" {
		t.Fatal("failed apply removed shared root", e)
	}
	t.Log("partial apply rollback preserved root and removed owned leaves")
}
