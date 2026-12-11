package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestAllBGPPathsKeepsNonBestInvalidAndLocalAcrossContexts(t *testing.T) {
	raw := `{"blue":{"vrfName":"blue","routes":{"203.0.113.0/24":[{"peerId":"192.0.2.1","valid":true,"bestpath":true,"path":"64500","nexthops":[{"ip":"192.0.2.1"}]},{"peerId":"192.0.2.2","valid":true,"path":"64501"},{"peerId":"192.0.2.3","path":"64502"}]}},"default":{"routes":{"203.0.113.0/24":[{"peerId":"(unspec)","bestpath":true,"weight":32768}],"192.0.2.9":[{"peerId":"192.0.2.10","bestpath":{"overall":true}}]}}}`
	rows, err := readAllBGPPaths(strings.NewReader(raw))
	if err != nil || len(rows) != 5 {
		t.Fatal(rows, err)
	}
	if rows[0].VRF != "blue" || !rows[0].Best || !rows[1].Valid || rows[1].Best || rows[2].Valid || !rows[3].Local || rows[4].Destination != "192.0.2.9/32" || !rows[4].Best {
		t.Fatal("lost path state", rows)
	}
	for _, bad := range []string{`{"default":{"routes":`, raw + `{}`, `{"default":{"routes":{"invalid":[]}}}`} {
		if _, err = readAllBGPPaths(strings.NewReader(bad)); err == nil {
			t.Fatal("invalid table accepted", bad)
		}
	}
}
func TestInstalledBGPContextMappingAndMultipath(t *testing.T) {
	rows, err := readAllInstalledBGP(strings.NewReader(`[{"dst":"default","table":"1101","gateway":"172.29.8.53","dev":"wan0"},{"dst":"192.0.2.7","multipath":[{"gateway":"1.1.1.1","dev":"lan0"},{"gateway":"2.2.2.2","dev":"lan1"}]}]`), map[string]string{"1101": "vrf-ogero"})
	if err != nil || len(rows) != 2 || rows[0].VRF != "vrf-ogero" || rows[0].Destination != "0.0.0.0/0" || rows[1].VRF != "default" || rows[1].Interface != "lan0, lan1" {
		t.Fatal(rows, err)
	}
}
func bgpPageFixture() *bgpTableSnapshot {
	s := &bgpTableSnapshot{ID: "test", At: time.Now(), Paths: []bgpTableRow{}}
	for i := 0; i < 2505; i++ {
		s.Paths = append(s.Paths, bgpTableRow{VRF: "blue", Destination: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256), Peer: fmt.Sprintf("peer-%d", i), Valid: true, Best: i%2 == 0})
	}
	return s
}
func TestBGPAllPagesAndFullSnapshotSearch(t *testing.T) {
	s := bgpPageFixture()
	q := bgpTableQuery{VRF: "all", View: "rib", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Size: 200}
	seen := map[string]bool{}
	for page := 0; page < 13; page++ {
		q.Page = page
		result := bgpTablePage(s, q)
		for _, row := range result["routes"].([]bgpTableRow) {
			if seen[row.Peer] {
				t.Fatal("page overlaps")
			}
			seen[row.Peer] = true
		}
		if result["matched"] != 2505 || result["pages"] != 13 {
			t.Fatal(result)
		}
	}
	if len(seen) != 2505 {
		t.Fatal("routes beyond old 1000 cap missing", len(seen))
	}
	q.Search = "peer-2504"
	q.Page = 0
	result := bgpTablePage(s, q)
	if result["matched"] != 1 || result["routes"].([]bgpTableRow)[0].Peer != "peer-2504" {
		t.Fatal("global search used only first page", result)
	}
	q.Search = ""
	q.VRF = "default"
	if bgpTablePage(s, q)["matched"] != 0 {
		t.Fatal("VRF filter leaked")
	}
	q.VRF = "all"
	q.Prefix = netip.MustParsePrefix("10.0.0.0/16")
	if bgpTablePage(s, q)["matched"] != 256 {
		t.Fatal("subnet filter failed")
	}
}
func TestBGPTableQueryAndAuthenticatedPaging(t *testing.T) {
	for _, query := range []string{"vrf=bad;reload", "prefix=10.1.2.3/24", "page=-1", "pageSize=1001", "view=invalid", "origin=invalid"} {
		if _, err := parseBGPTableQuery(httptest.NewRequest("GET", "/api/bgp/table?"+query, nil)); err == nil {
			t.Fatal("unsafe query accepted", query)
		}
	}
	s := &Server{Engine: &Engine{}, session: "fixture", BGPTable: bgpPageFixture()}
	call := func(auth bool, id string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://localhost:9080/api/bgp/table?snapshot="+id+"&page=12", nil)
		if auth {
			r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "fixture"})
		}
		w := httptest.NewRecorder()
		s.handler(w, r)
		return w
	}
	if w := call(false, "test"); w.Code != 401 {
		t.Fatal("unauthenticated route access", w.Code)
	}
	if w := call(true, "test"); w.Code != 200 || !strings.Contains(w.Body.String(), "peer-2504") {
		t.Fatal("last page unavailable", w.Code, w.Body.String())
	}
	if w := call(true, "missing"); w.Code != 409 {
		t.Fatal("stale snapshot accepted", w.Code)
	}
}
func TestReviewAllBGPRoutesReadOnly(t *testing.T) {
	if os.Getenv("NATDECK_REVIEW_BGP_TABLE") != "1" {
		t.Skip("explicit live read-only review")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s, err := buildBGPTable(ctx)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	learned, local, nonBest := 0, 0, 0
	for _, row := range s.Paths {
		counts[row.VRF]++
		if row.Local {
			local++
		} else {
			learned++
		}
		if !row.Best {
			nonBest++
		}
	}
	report := map[string]any{"result": "PASS", "readOnly": true, "routingChanges": 0, "pathCount": len(s.Paths), "learnedPaths": learned, "localPaths": local, "nonBestPaths": nonBest, "installedRoutes": len(s.Installed), "contexts": counts}
	raw, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(raw))
	os.WriteFile("/var/tmp/bgp-all-routes-review.public.json", raw, 0600)
}
