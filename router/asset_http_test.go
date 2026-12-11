package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestDashboardCompressionNegotiation(t *testing.T) {
	for header, want := range map[string]bool{"": false, "br": false, "gzip": true, "br, gzip, deflate": true, "gzip;q=0, *;q=1": false, "gzip ; q=0.5": true, "gzip;q=bad": false, "*;q=0.2": true, "gzip;q=2": false} {
		if got := acceptsDashboardGzip(header); got != want {
			t.Fatalf("%q: %v != %v", header, got, want)
		}
	}
}
func TestDashboardAssetsCompressedAndRevalidated(t *testing.T) {
	s := &Server{}
	request := func(path, encoding, etag string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://localhost"+path, nil)
		r.Header.Set("Accept-Encoding", encoding)
		r.Header.Set("If-None-Match", etag)
		w := httptest.NewRecorder()
		s.handler(w, r)
		return w
	}
	for _, path := range []string{"/app.js", "/style.css", "/console.css"} {
		plain := request(path, "", "")
		compressed := request(path, "gzip", "")
		if plain.Code != 200 || compressed.Code != 200 || compressed.Header().Get("Content-Encoding") != "gzip" {
			t.Fatal(path, plain.Code, compressed.Code)
		}
		reader, err := gzip.NewReader(bytes.NewReader(compressed.Body.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := io.ReadAll(reader)
		reader.Close()
		if err != nil || !bytes.Equal(decoded, plain.Body.Bytes()) {
			t.Fatal("compressed asset differs", path, err)
		}
		if compressed.Body.Len() >= plain.Body.Len()*3/4 {
			t.Fatal("insufficient asset compression", path, compressed.Body.Len(), plain.Body.Len())
		}
		t.Logf("%s: %d -> %d bytes", path, plain.Body.Len(), compressed.Body.Len())
		tag := compressed.Header().Get("ETag")
		if tag == "" || tag == plain.Header().Get("ETag") || !strings.Contains(compressed.Header().Get("Cache-Control"), "no-cache") {
			t.Fatal("unsafe representation cache", path)
		}
		cached := request(path, "gzip", tag)
		if cached.Code != 304 || cached.Body.Len() != 0 {
			t.Fatal("repeat asset transferred again", path, cached.Code)
		}
		if request(path, "gzip", `W/`+tag).Code != 304 || request(path, "gzip", `"old", `+tag).Code != 304 {
			t.Fatal("valid validator ignored", path)
		}
		if request(path, "gzip", `"previous-release"`).Code != 200 || request(path, "", tag).Code != 200 {
			t.Fatal("stale asset treated as current", path)
		}
	}
	if r := request("/", "gzip", `*`); r.Code != 200 || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("HTML must stay fresh")
	}
	if request("/missing.js", "gzip", "").Code != 404 {
		t.Fatal("unknown asset exposed")
	}
	r := httptest.NewRequest("GET", "http://untrusted.invalid/app.js", nil)
	w := httptest.NewRecorder()
	s.handler(w, r)
	if w.Code != 403 {
		t.Fatal("asset cache bypassed host validation")
	}
}
func TestDashboardConfigCompressedPrivateAndAuthenticated(t *testing.T) {
	s := &Server{Engine: &Engine{Current: Config{AddressLists: []AddressList{{Name: "Large fixture", Subnets: make([]string, 1500)}}}}, session: "expected"}
	for i := range s.Engine.Current.AddressLists[0].Subnets {
		s.Engine.Current.AddressLists[0].Subnets[i] = "203.0.113.0/24"
	}
	request := func(auth bool, encoding string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://localhost/api/config", nil)
		r.Header.Set("Accept-Encoding", encoding)
		if auth {
			r.Header.Set("Cookie", "natdeck_session=expected")
		}
		w := httptest.NewRecorder()
		s.handler(w, r)
		return w
	}
	if request(false, "gzip").Code != 401 {
		t.Fatal("compression bypassed login")
	}
	plain := request(true, "")
	compressed := request(true, "gzip")
	if plain.Code != 200 || compressed.Code != 200 {
		t.Fatal(plain.Code, compressed.Code)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	var a, b any
	if json.Unmarshal(plain.Body.Bytes(), &a) != nil || json.Unmarshal(decoded, &b) != nil || !same(a, b) {
		t.Fatal("config changed during compression")
	}
	if compressed.Header().Get("Cache-Control") != "no-store" || compressed.Header().Get("ETag") != "" {
		t.Fatal("configuration became cacheable")
	}
	if compressed.Body.Len() > plain.Body.Len()/4 {
		t.Fatal("configuration transfer was not reduced")
	}
}

func TestReviewDashboardSavedConfigTransferSize(t *testing.T) {
	path := os.Getenv("NATDECK_ASSET_REVIEW")
	if path == "" {
		t.Skip("explicit read-only config size review disabled")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if json.Unmarshal(raw, &c) != nil {
		t.Fatal("configuration unreadable")
	}
	r := httptest.NewRequest("GET", "http://localhost/api/config", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	w := httptest.NewRecorder()
	replyDashboardConfig(w, r, publicConfig(c))
	plain, _ := json.Marshal(publicConfig(c))
	t.Logf("saved configuration: %d -> %d bytes", len(plain)+1, w.Body.Len())
	if w.Body.Len() > len(plain)/2 {
		t.Fatal("configuration compression insufficient")
	}
}
