package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestNATCleanupMatcherMatchesReference(t *testing.T) {
	random := rand.New(rand.NewSource(48152))
	sources := []string{"100.64.0.0/10", "100.100.0.0/16", "0.0.0.0/0"}
	destinations := []string{"203.0.113.0/24", "1.1.1.0/24", "91.240.83.0/26", "0.0.0.0/0"}
	publics := []string{"95.214.212.100", "91.240.83.186", "185.139.12.252"}
	makeConfig := func() Config {
		c := Config{}
		for i := 0; i < 17; i++ {
			r := SourceNATRule{Name: fmt.Sprint("Rule", i), Sources: []string{sources[random.Intn(len(sources))]}, PublicIP: publics[random.Intn(len(publics))], Ingress: fmt.Sprint("lan", random.Intn(2)), Egress: []string{fmt.Sprint("wan", random.Intn(3))}, RoutingPriority: i + 1, Disabled: random.Intn(10) == 0}
			if random.Intn(2) == 0 {
				r.Destinations = []string{destinations[random.Intn(len(destinations))]}
			}
			if random.Intn(3) == 0 {
				r.Egress = append(r.Egress, "spare0")
			}
			switch random.Intn(3) {
			case 1:
				r.RoutingVRF = "provider"
			case 2:
				r.NextHop = "10.22.60.1"
			}
			switch random.Intn(3) {
			case 1:
				r.Protocol = "tcp,udp"
				r.DestinationPorts = "443,8000-8010"
			case 2:
				r.Protocol = "icmp"
			}
			if random.Intn(4) == 0 {
				r.SourceExcludedSubnets = []string{"100.100.100.0/24"}
			}
			if random.Intn(4) == 0 {
				r.DestinationExcludedSubnets = []string{"203.0.113.7/32"}
			}
			c.SourceNATRules = append(c.SourceNATRules, r)
		}
		return c
	}
	ips := []string{"100.100.100.7", "100.108.184.3", "95.214.212.101"}
	targets := []string{"203.0.113.7", "1.1.1.1", "91.240.83.1", "8.8.8.8"}
	for trial := 0; trial < 40; trial++ {
		old, next := compileNATCleanup(makeConfig()), compileNATCleanup(makeConfig())
		routes := []natSpecificRoute{{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Outputs: []string{"wan0"}}, {Prefix: netip.MustParsePrefix("1.1.1.0/24"), Outputs: []string{"wan1", "wan2"}}, {Prefix: netip.MustParsePrefix("91.240.83.0/26"), Throw: trial%2 == 0, Unresolved: trial%2 != 0}}
		for _, preferOld := range []bool{false, true} {
			for _, preferNext := range []bool{false, true} {
				matcher := newNATCleanupMatcher(old, next, routes, preferOld, preferNext)
				for n := 0; n < 100; n++ {
					f := natFlow(ips[random.Intn(len(ips))], targets[random.Intn(len(targets))], publics[random.Intn(len(publics))])
					f.Protocol = []uint8{1, 6, 17}[random.Intn(3)]
					f.DestinationPort = []uint16{80, 443, 8005}[random.Intn(3)]
					want, wantAmbiguous := natCleanupNeededWithRoutes(old, next, f, routes, preferOld, preferNext)
					got, ambiguous := matcher.needed(f)
					if got != want || ambiguous != wantAmbiguous {
						t.Fatalf("trial=%d oldPreference=%v nextPreference=%v flow=%+v got=%v/%v want=%v/%v", trial, preferOld, preferNext, f, got, ambiguous, want, wantAmbiguous)
					}
				}
			}
		}
	}
}
func TestNATCleanupMatcherDoesNotAllocatePerConnection(t *testing.T) {
	old, next := natCleanupFixture(), natCleanupFixture()
	next.SourceNATRules[0].PublicIP = "91.240.83.186"
	matcher := newNATCleanupMatcher(compileNATCleanup(old), compileNATCleanup(next), nil, false, false)
	f := natFlow("100.100.100.7", "8.8.8.8", "95.214.212.100")
	if allocations := testing.AllocsPerRun(1000, func() {
		reset, ambiguous := matcher.needed(f)
		if !reset || ambiguous {
			panic("bad match")
		}
	}); allocations != 0 {
		t.Fatal("per-connection heap allocations", allocations)
	}
}

func TestReviewNATCleanupMatcherReadOnlySnapshot(t *testing.T) {
	if os.Getenv("NATDECK_REVIEW_NAT_MATCHER") != "1" {
		t.Skip("explicit read-only performance review required")
	}
	raw, err := os.ReadFile("/var/lib/natdeck/config.json")
	if err != nil {
		t.Fatal(err)
	}
	var old Config
	if err = json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	var next Config
	if err = json.Unmarshal(raw, &next); err != nil {
		t.Fatal(err)
	}
	for i := range next.SourceNATRules {
		if !next.SourceNATRules[i].Disabled && next.SourceNATRules[i].RoutingVRF != "" {
			next.SourceNATRules[i].PublicIP = "203.0.113.251"
			break
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	routes, err := natSpecificRoutes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := openNATConntrack(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.close()
	start := time.Now()
	flows, err := socket.dump()
	if err != nil {
		t.Fatal(err)
	}
	dumpSeconds := time.Since(start).Seconds()
	previous, proposed := compileNATCleanup(old), compileNATCleanup(next)
	decisions := make([]uint8, len(flows))
	start = time.Now()
	for i, f := range flows {
		reset, ambiguous := natCleanupNeededWithRoutes(previous, proposed, f, routes, old.PreferMainSpecificRoutes, next.PreferMainSpecificRoutes)
		if reset {
			decisions[i] |= 1
		}
		if ambiguous {
			decisions[i] |= 2
		}
	}
	referenceSeconds := time.Since(start).Seconds()
	matcher := newNATCleanupMatcher(previous, proposed, routes, old.PreferMainSpecificRoutes, next.PreferMainSpecificRoutes)
	start = time.Now()
	resets, skips := 0, 0
	for i, f := range flows {
		reset, ambiguous := matcher.needed(f)
		value := uint8(0)
		if reset {
			value |= 1
			resets++
		}
		if ambiguous {
			value |= 2
			skips++
		}
		if value != decisions[i] {
			t.Fatal("snapshot decision mismatch", i)
		}
	}
	optimizedSeconds := time.Since(start).Seconds()
	report := map[string]any{"result": "PASS", "readOnly": true, "connectionsDeleted": 0, "eligibleNATConnections": len(flows), "dumpSeconds": dumpSeconds, "referenceClassificationSeconds": referenceSeconds, "optimizedClassificationSeconds": optimizedSeconds, "classificationSpeedup": referenceSeconds / optimizedSeconds, "allDecisionsIdentical": true, "simulatedResetCandidates": resets, "ambiguousSkipped": skips}
	encoded, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(encoded))
	if err = os.WriteFile("/var/tmp/nat-cleanup-matcher-review.public.json", encoded, 0600); err != nil {
		t.Fatal(err)
	}
}
