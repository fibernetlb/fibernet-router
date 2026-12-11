package main

import (
	"strings"
	"testing"
)

func anySourceFixture() Config {
	c := addressListFixture()
	c.AddressLists = append(c.AddressLists, AddressList{Name: "Real Subnets", Subnets: []string{"95.214.212.0/24", "95.214.213.0/24", "95.214.215.0/24", "91.240.83.184/29"}})
	r := &c.SourceNATRules[0]
	r.SourceAddressLists = nil
	r.SourceStaticSubnets = nil
	r.Sources = []string{"0.0.0.0/0"}
	r.SourceExcludedAddressLists = []string{"Real Subnets"}
	return c
}
func TestAnySourceWithExclusions(t *testing.T) {
	c := anySourceFixture()
	if err := validate(c); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{sourceNATNFT(c), policyNFT(c)} {
		for _, ip := range []string{"95.214.212.0/24", "95.214.213.0/24", "95.214.215.0/24", "91.240.83.184/29", "111.1.1.30", "111.1.1.254"} {
			if !strings.Contains(text, ip) {
				t.Fatal("missing exception", ip, text)
			}
		}
	}
	routes, err := vrfPolicyReturns(c, allPolicyRules(c)[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 || routes[0].Prefix != "100.64.0.0/10" {
		t.Fatal("wildcard generated unsafe return routes", routes)
	}
	c.SourceNATRules[0].SourceExcludedAddressLists = nil
	if validate(c) == nil {
		t.Fatal("wildcard without exceptions accepted")
	}
	c = anySourceFixture()
	c.AddressLists[len(c.AddressLists)-1].Disabled = true
	if validate(c) == nil {
		t.Fatal("disabled list satisfies wildcard exclusion")
	}
	c = anySourceFixture()
	c.Routes = nil
	if err := validate(c); err != nil || len(activePolicy(c)) != 0 {
		t.Fatal("missing wildcard returns must suspend the saved rule", err)
	}
	c = anySourceFixture()
	c.SourceNATRules[0].PublicIP = "111.1.1.30"
	if validate(c) == nil {
		t.Fatal("protected public NAT address accepted")
	}
}
func TestKernelAnySourceExcludesRealAndManagement(t *testing.T) {
	kernelEngine(t)
	c := anySourceFixture()
	c.SourceNATRules[0].Egress = []string{"eth0"}
	// Use the output hook for synthetic packets within this disposable namespace.
	policy := strings.Replace(policyNFT(c), "hook prerouting", "hook output", 1)
	policy = strings.ReplaceAll(policy, `iifname "lan0"`, `oifname "eth0"`)
	nat := strings.ReplaceAll(sourceNATNFT(c), `iifname "lan0"`, `oifname "eth0"`)
	mustRun(t, Command{Args: []string{"nft", "-f", "-"}, Input: policy + nat})
	for _, ip := range []string{"100.108.184.3/32", "95.214.212.10/32", "111.1.1.30/32"} {
		mustRun(t, cmd("ip", "addr", "add", ip, "dev", "eth0"))
	}
	mustRun(t, cmd("ip", "route", "add", "157.240.0.0/16", "dev", "eth0"))
	script := `import socket
for src in ['100.108.184.3','95.214.212.10','111.1.1.30']:
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((src,0));s.sendto(b'test',('157.240.2.1',443));s.close()
`
	mustRun(t, Command{Args: []string{"python3", "-c", script}})
	for _, target := range [][]string{{"inet", policyTableName, "select_table"}, {"ip", sourceNATTable, "postrouting"}} {
		raw := mustRun(t, cmd("nft", "list", "chain", target[0], target[1], target[2]))
		if !strings.Contains(raw, "counter packets 1 ") {
			t.Fatal("only private client should match; real and management sources must skip", raw)
		}
	}
}
