package main

import (
	"strings"
	"testing"
)

func TestSourceNATPublicPoolValidationAndRendering(t *testing.T) {
	c := sourceNATFixture()
	c.SourceNATRules[0].PublicIP = "95.214.212.128/26"
	if err := validateSourceNAT(c); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sourceNATNFT(c), "snat to 95.214.212.128-95.214.212.191 persistent comment") {
		t.Fatal(sourceNATNFT(c))
	}
	for _, bad := range []string{"95.214.212.129/26", "10.0.0.0/8", "100.64.0.0/10", "0.0.0.0/0", "192.0.0.0/8", "224.0.0.0/4", "95.214.212.128/26;flush ruleset", "::/0", "111.1.1.0/24"} {
		c.SourceNATRules[0].PublicIP = bad
		if validateSourceNAT(c) == nil {
			t.Fatal("accepted invalid pool", bad)
		}
	}
	c.SourceNATRules[0].PublicIP = "95.214.212.100"
	if !strings.Contains(sourceNATNFT(c), "snat to 95.214.212.100 comment") {
		t.Fatal("single-IP output changed")
	}
}
func TestSourceNATPoolCleanupMembership(t *testing.T) {
	for _, tc := range []struct {
		old, next, actual string
		reset             bool
	}{
		{"95.214.212.128/26", "95.214.212.128/26", "95.214.212.128", false},
		{"95.214.212.128/26", "95.214.212.128/26", "95.214.212.191", false},
		{"95.214.212.128/26", "95.214.212.128/27", "95.214.212.150", false},
		{"95.214.212.128/26", "95.214.212.128/27", "95.214.212.190", true},
		{"95.214.212.100", "95.214.212.128/26", "95.214.212.100", true},
		{"95.214.212.128/26", "95.214.212.200", "95.214.212.191", true},
		{"95.214.212.128/26", "95.214.212.200", "95.214.212.200", false},
	} {
		a, b := natCleanupFixture(), natCleanupFixture()
		a.SourceNATRules[0].PublicIP = tc.old
		b.SourceNATRules[0].PublicIP = tc.next
		old, next := compileNATCleanup(a), compileNATCleanup(b)
		f := natFlow("100.100.100.7", "1.1.1.1", tc.actual)
		r, amb := natCleanupNeeded(old, next, f)
		m, ma := newNATCleanupMatcher(old, next, nil, false, false).needed(f)
		if r != tc.reset || m != r || amb || ma {
			t.Fatal(tc, r, m, amb, ma)
		}
	}
}
func TestTorchNATPublicPoolExpansion(t *testing.T) {
	c := sourceNATFixture()
	c.SourceNATRules[0].PublicIP = "95.214.212.128/26"
	r, err := resolveTorchNAT(c, torchRequest{Interface: "wan0", Address: "100.108.184.3", IncludeNAT: true})
	if err != nil || !strings.Contains(strings.Join(r.CaptureAddresses, ","), "95.214.212.128/26") {
		t.Fatal(r, err)
	}
	if !strings.Contains(torchFilter(r), "net 95.214.212.128/26") {
		t.Fatal(torchFilter(r))
	}
	r, err = resolveTorchNAT(c, torchRequest{Interface: "lan0", Address: "95.214.212.191", IncludeNAT: true})
	if err != nil || strings.Join(r.CaptureAddresses, ",") != "100.108.184.3/32" {
		t.Fatal(r, err)
	}
}
