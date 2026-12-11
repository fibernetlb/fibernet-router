package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSourceNATCountersUseNativeTableOnly(t *testing.T) {
	calls := 0
	e := &Engine{Current: sourceNATFixture(), Run: func(c Command) (string, error) {
		calls++
		if strings.Join(c.Args, " ") != "nft -j list table ip natdeck_snat" {
			return "", fmt.Errorf("unexpected command %v", c.Args)
		}
		return `{"nftables":[{"rule":{"comment":"Meta","expr":[{"counter":{"packets":10,"bytes":100}}]}}]}`, nil
	}}
	s := &Server{Engine: e}
	w := httptest.NewRecorder()
	s.sourceNATAPI(w, httptest.NewRequest("GET", "/api/source-nat/status", nil))
	var result struct {
		Available bool
		Counters  map[string]sourceNATCounter
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.Available || calls != 1 || result.Counters["Meta"].Packets != 10 {
		t.Fatal(calls, w.Body.String())
	}
}
