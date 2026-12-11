package main

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
)

const canonicalCacheBytes = 4 << 20
const canonicalCacheEntries = 64

type prefixCacheEntry struct {
	Rows []string
	Cost int
	Used uint64
}

var canonicalPrefixCache = struct {
	sync.Mutex
	Entries map[[32]byte]prefixCacheEntry
	Bytes   int
	Clock   uint64
}{Entries: map[[32]byte]prefixCacheEntry{}}

func canonicalASNPrefixes(rows []string) ([]string, error) {
	if len(rows) < 64 {
		return canonicalASNPrefixesUncached(rows)
	}
	// Cache pure prefix normalization by the complete input content. Updates to
	// ASN data or address lists immediately produce another key; no TTL or stale
	// configuration is reused. Returned slices never share cached mutable arrays.
	hash := sha256.New()
	var length [8]byte
	for _, row := range rows {
		binary.BigEndian.PutUint64(length[:], uint64(len(row)))
		hash.Write(length[:])
		hash.Write([]byte(row))
	}
	var key [32]byte
	copy(key[:], hash.Sum(nil))
	cache := &canonicalPrefixCache
	cache.Lock()
	cache.Clock++
	if entry, ok := cache.Entries[key]; ok {
		entry.Used = cache.Clock
		cache.Entries[key] = entry
		out := append([]string{}, entry.Rows...)
		cache.Unlock()
		return out, nil
	}
	cache.Unlock()
	out, err := canonicalASNPrefixesUncached(rows)
	if err != nil {
		return nil, err
	}
	cost := 128
	for _, row := range out {
		cost += 24 + len(row)
	}
	if cost > canonicalCacheBytes {
		return out, nil
	}
	cache.Lock()
	defer cache.Unlock()
	cache.Clock++
	if old, ok := cache.Entries[key]; ok {
		cache.Bytes -= old.Cost
		delete(cache.Entries, key)
	}
	for len(cache.Entries) >= canonicalCacheEntries || cache.Bytes+cost > canonicalCacheBytes {
		var oldest [32]byte
		used := ^uint64(0)
		for candidate, entry := range cache.Entries {
			if entry.Used < used {
				oldest = candidate
				used = entry.Used
			}
		}
		old := cache.Entries[oldest]
		cache.Bytes -= old.Cost
		delete(cache.Entries, oldest)
	}
	cache.Entries[key] = prefixCacheEntry{Rows: append([]string{}, out...), Cost: cost, Used: cache.Clock}
	cache.Bytes += cost
	return out, nil
}
