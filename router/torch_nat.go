package main

import (
	"errors"
	"net/netip"
	"sort"
)

type torchNATMapping struct {
	Name     string   `json:"name"`
	Sources  []string `json:"sources"`
	PublicIP string   `json:"publicIP"`
}

func torchAddressPrefix(text string) (netip.Prefix, bool) {
	if addr, err := netip.ParseAddr(text); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	prefix, err := netip.ParsePrefix(text)
	return prefix, err == nil
}
func torchAddresses(r torchRequest) []string {
	if len(r.CaptureAddresses) > 0 {
		return r.CaptureAddresses
	}
	if r.Address != "" {
		return []string{r.Address}
	}
	return nil
}
func resolveTorchNAT(c Config, r torchRequest) (torchRequest, error) {
	client, internet := false, false
	for _, rule := range c.SourceNATRules {
		if rule.Disabled {
			continue
		}
		if containsIngress(rule.Ingress, rule.Ingresses, r.Interface) || (rule.AnyIngress && !sourceNATOutputContains(rule.Egress, r.Interface)) {
			client = true
		}
		for _, iface := range rule.Egress {
			if iface == r.Interface {
				internet = true
			}
		}
	}
	if client && !internet {
		r.InterfaceRole = "client"
	} else if internet && !client {
		r.InterfaceRole = "internet"
	}
	if !r.IncludeNAT || r.Address == "" {
		return r, nil
	}
	selected, ok := torchAddressPrefix(r.Address)
	if !ok || !selected.Addr().Is4() {
		return r, nil
	}
	addresses := map[string]bool{r.Address: true}
	publics := map[string]bool{}
	for _, rule := range c.SourceNATRules {
		if rule.Disabled || !sourceIngressAvailable(c, rule) {
			continue
		}
		relevant := rule.AnyIngress || containsIngress(rule.Ingress, rule.Ingresses, r.Interface)
		for _, iface := range rule.Egress {
			if iface == r.Interface && interfaceAvailable(c, iface) {
				relevant = true
			}
		}
		if !relevant {
			continue
		}
		public, err := sourceNATPublicPrefix(rule.PublicIP)
		if err != nil {
			continue
		}
		publicMatch := selected.Overlaps(public)
		sourceMatch := false
		for _, text := range sourceNATSources(rule) {
			p, err := netip.ParsePrefix(text)
			if err == nil && selected.Overlaps(p) {
				sourceMatch = true
			}
		}
		if !publicMatch && !sourceMatch {
			continue
		}
		// Translate a private-address query to the public IP without broadening its
		// private-side filter to every client in the mapping. A public-IP query may
		// legitimately represent multiple source subnets, so those are made explicit.
		publics[rule.PublicIP] = true
		if containsIngress(rule.Ingress, rule.Ingresses, r.Interface) || (rule.AnyIngress && !sourceNATOutputContains(rule.Egress, r.Interface)) {
			// The client side already carries the original private address. Including
			// the public alias here would count unrelated inbound public-IP services.
			if publicMatch {
				for _, text := range sourceNATSources(rule) {
					addresses[text] = true
				}
				if selected.Bits() >= public.Bits() && public.Contains(selected.Addr()) {
					delete(addresses, r.Address)
				}
			}
		} else {
			addresses[rule.PublicIP] = true
			if publicMatch {
				for _, text := range sourceNATSources(rule) {
					addresses[text] = true
				}
			}
		}
		r.NATMappings = append(r.NATMappings, torchNATMapping{rule.Name, sourceNATSources(rule), rule.PublicIP})
	}
	if len(addresses) > 128 {
		return r, errors.New("NAT-aware address filter exceeds 128 addresses/subnets; narrow the filter or turn off NAT matching")
	}
	for address := range addresses {
		r.CaptureAddresses = append(r.CaptureAddresses, address)
	}
	sort.Strings(r.CaptureAddresses)
	// A shared public IP cannot identify one private client from WAN packet
	// headers alone. Report that limitation instead of attributing others' rates.
	for public := range publics {
		sources := map[string]bool{}
		for _, rule := range c.SourceNATRules {
			pool, err := sourceNATPublicPrefix(public)
			other, otherErr := sourceNATPublicPrefix(rule.PublicIP)
			if !rule.Disabled && err == nil && otherErr == nil && pool.Overlaps(other) {
				for _, text := range sourceNATSources(rule) {
					sources[text] = true
					p, err := netip.ParsePrefix(text)
					if err == nil && p.Bits() < 32 {
						r.SharedPublicIP = true
					}
				}
			}
		}
		if len(sources) > 1 {
			r.SharedPublicIP = true
		}
	}
	return r, nil
}

func sourceNATOutputContains(rows []string, want string) bool {
	for _, s := range rows {
		if s == want {
			return true
		}
	}
	return false
}
