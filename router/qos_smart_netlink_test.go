package main

import (
	"context"
	"encoding/binary"
	"testing"
)

func TestSmartNFTDecoderAndReadOnlyGuard(t *testing.T) {
	number := func(n uint64) []byte { b := make([]byte, 8); binary.BigEndian.PutUint64(b, n); return b }
	raw := func(bytes uint64) []byte {
		counter := append(natAttr(1, number(bytes)), natAttr(2, number(10))...)
		expr := append(natAttr(1, []byte("counter\x00")), natAttr(0x8002, counter)...)
		attrs := append(natAttr(1, []byte(smartTable+"\x00")), natAttr(2, []byte("classify\x00"))...)
		attrs = append(attrs, natAttr(3, number(7))...)
		attrs = append(attrs, natAttr(0x8004, natAttr(0x8001, expr))...)
		comment := []byte("Priority clients\x00")
		attrs = append(attrs, natAttr(7, append([]byte{0, byte(len(comment))}, comment...))...)
		return append([]byte{1, 0, 0, 0}, attrs...)
	}
	c, name, err := decodeSmartNFTRule(raw(1000), 2216)
	if err != nil || name != "Priority clients" || c.Bytes != 1000 || c.Packets != 10 {
		t.Fatal(c, name, err)
	}
	next, _, err := decodeSmartNFTRule(raw(50000), 2216)
	if err != nil || next.Generation != c.Generation {
		t.Fatal("counter values changed baseline identity", err)
	}
	reset, _, err := decodeSmartNFTRule(raw(50000), 2217)
	if err != nil || reset.Generation == c.Generation {
		t.Fatal("table recreation did not reset baseline", err)
	}
	if _, _, err = decodeSmartNFTRule(raw(1)[:10], 1); err == nil {
		t.Fatal("truncated rule accepted")
	}
	socket := &natConntrackSocket{fd: -1, ctx: context.Background()}
	for _, kind := range []uint16{0xa00, 0xa02, 0xa06, 0xa08, 0xa0d, 0xa19, 0x101} {
		if err := smartNFTRequest(socket, kind, nil, false); err == nil {
			t.Fatal("mutation, reset, set or conntrack request accepted", kind)
		}
		if socket.seq != 0 {
			t.Fatal("forbidden request reached socket")
		}
	}
}
