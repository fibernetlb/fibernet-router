package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

type dashboardAsset struct {
	raw, compressed []byte
	etag            string
	contentType     string
}

var dashboardAssetsOnce sync.Once
var dashboardAssets map[string]dashboardAsset

func acceptsDashboardGzip(value string) bool {
	wildcard := false
	for _, part := range strings.Split(strings.ToLower(value), ",") {
		fields := strings.Split(strings.TrimSpace(part), ";")
		quality := 1.0
		for _, field := range fields[1:] {
			pair := strings.SplitN(strings.TrimSpace(field), "=", 2)
			if len(pair) == 2 && pair[0] == "q" {
				q, err := strconv.ParseFloat(pair[1], 64)
				if err != nil || q < 0 || q > 1 {
					quality = 0
				} else {
					quality = q
				}
			}
		}
		fields[0] = strings.TrimSpace(fields[0])
		if fields[0] == "gzip" {
			return quality > 0
		}
		if fields[0] == "*" {
			wildcard = quality > 0
		}
	}
	return wildcard
}
func gzipDashboardBytes(raw []byte) []byte {
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	_, _ = writer.Write(raw)
	_ = writer.Close()
	return buffer.Bytes()
}
func loadDashboardAssets() {
	dashboardAssets = map[string]dashboardAsset{}
	for _, name := range []string{"/index.html", "/app.js", "/style.css", "/console.css"} {
		raw, err := assets.ReadFile("static" + name)
		if err != nil {
			continue
		}
		kind := "text/css; charset=utf-8"
		if name == "/app.js" {
			kind = "text/javascript; charset=utf-8"
		}
		if name == "/index.html" {
			kind = "text/html; charset=utf-8"
		}
		dashboardAssets[name] = dashboardAsset{raw: raw, compressed: gzipDashboardBytes(raw), etag: fmt.Sprintf("%x", sha256.Sum256(raw)), contentType: kind}
	}
}
func dashboardETagMatches(header, etag string) bool {
	for _, value := range strings.Split(header, ",") {
		value = strings.TrimSpace(value)
		if value == "*" || strings.TrimPrefix(value, "W/") == etag {
			return true
		}
	}
	return false
}
func (s *Server) serveDashboardAsset(w http.ResponseWriter, r *http.Request, path string) {
	dashboardAssetsOnce.Do(loadDashboardAssets)
	asset, ok := dashboardAssets[path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", asset.contentType)
	w.Header().Add("Vary", "Accept-Encoding")
	data := asset.raw
	variant := "identity"
	if acceptsDashboardGzip(r.Header.Get("Accept-Encoding")) {
		data = asset.compressed
		variant = "gzip"
		w.Header().Set("Content-Encoding", "gzip")
	}
	// HTML stays fresh. Static code/styles may be stored, but must revalidate
	// their content fingerprint on every visit so deployments appear immediately.
	if path == "/index.html" {
		w.Header().Set("Cache-Control", "no-store")
	} else {
		etag := `"` + asset.etag + "-" + variant + `"`
		w.Header().Set("Cache-Control", "private, no-cache")
		w.Header().Set("ETag", etag)
		if dashboardETagMatches(r.Header.Get("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}
func replyDashboardConfig(w http.ResponseWriter, r *http.Request, value any) {
	w.Header().Set("Cache-Control", "no-store")
	raw, err := json.Marshal(value)
	if err != nil {
		fail(w, 500, fmt.Errorf("configuration encoding failed"))
		return
	}
	replyDashboardJSON(w, r, raw)
}
func replyDashboardJSON(w http.ResponseWriter, r *http.Request, raw []byte) {
	w.Header().Set("Cache-Control", "no-store")
	raw = append(raw, '\n')
	w.Header().Set("Content-Type", "application/json")
	w.Header().Add("Vary", "Accept-Encoding")
	if len(raw) > 1024 && acceptsDashboardGzip(r.Header.Get("Accept-Encoding")) {
		raw = gzipDashboardBytes(raw)
		w.Header().Set("Content-Encoding", "gzip")
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	_, _ = w.Write(raw)
}
