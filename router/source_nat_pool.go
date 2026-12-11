package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// PublicIP accepts an individual IPv4 or a canonical routed IPv4 pool.
// Pool endpoints are NAT identities, not interface network/broadcast addresses.
func sourceNATPublicPrefix(text string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(text); err == nil && a.Is4() {
		return netip.PrefixFrom(a, 32), nil
	}
	p, err := netip.ParsePrefix(text)
	if err != nil || !p.Addr().Is4() || p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("use one public IPv4 address or a canonical IPv4 pool, such as 95.214.212.128/26")
	}
	return p, nil
}
func validSourceNATPublic(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() {
		return false
	}
	for _, s := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4"} {
		if p.Overlaps(netip.MustParsePrefix(s)) {
			return false
		}
	}
	return true
}
func sourceNATPublicTarget(text string) string {
	p, err := sourceNATPublicPrefix(text)
	if err != nil {
		return ""
	}
	if p.Bits() == 32 {
		return p.Addr().String()
	}
	first := p.Addr().As4()
	last := first
	binary.BigEndian.PutUint32(last[:], binary.BigEndian.Uint32(first[:])|^natMask(p.Bits()))
	return p.Addr().String() + "-" + netip.AddrFrom4(last).String() + " persistent"
}
func natPublicContains(text string, ip uint32) bool {
	p, err := sourceNATPublicPrefix(text)
	return err == nil && ip&natMask(p.Bits()) == natIPv4(p.Addr())
}
func natCleanupActionChanged(before, after natCleanupAction, ip uint32) bool {
	if before.VRF != after.VRF || before.Egress != after.Egress || before.NextHop != after.NextHop {
		return true
	}
	if before.Public == after.Public {
		return false
	}
	return !natPublicContains(after.Public, ip)
}
