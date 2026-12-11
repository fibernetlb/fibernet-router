package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

func qosProviderSelector(provider, context string) string {
	if context == "" || context == provider {
		return fmt.Sprintf("%q", provider)
	}
	return fmt.Sprintf("{ %q, %q }", provider, context)
}

// Forwarded packets enter the forward hook with the VRF master as iifname.
// Accept that master only when it has one usable transport, so selecting one
// provider cannot accidentally classify another provider sharing the VRF.
func (s *Server) qosProviderContexts(names []string) (map[string]string, error) {
	contexts := map[string]string{}
	if len(names) == 0 {
		return contexts, nil
	}
	out, err := s.Engine.Run(cmd("ip", "-j", "-d", "link", "show"))
	if err != nil {
		return nil, err
	}
	var links []struct {
		Ifname, Master string
		Alias          string `json:"ifalias"`
		Flags          []string
		LinkInfo       struct {
			Kind      string `json:"info_kind"`
			SlaveKind string `json:"info_slave_kind"`
		} `json:"linkinfo"`
	}
	if json.Unmarshal([]byte(out), &links) != nil {
		return nil, fmt.Errorf("cannot inspect QoS provider routing contexts")
	}
	for _, name := range names {
		for _, link := range links {
			if link.Ifname != name || link.Master == "" || link.LinkInfo.SlaveKind != "vrf" {
				continue
			}
			for _, other := range links {
				// This managed veth carries only the router's own Internet traffic.
				// Other virtual links still count as possible provider transports.
				if other.Ifname == "fiber-egress" && other.Alias == "FIBER server-only Internet gateway" && other.LinkInfo.Kind == "veth" && other.LinkInfo.SlaveKind == "vrf" {
					continue
				}
				if other.Master == link.Master && other.Ifname != name && other.LinkInfo.Kind != "dummy" && strings.Contains(" "+strings.Join(other.Flags, " ")+" ", " UP ") {
					return nil, fmt.Errorf("VRF %s has multiple active transports; provider %s is ambiguous for QoS", link.Master, name)
				}
			}
			contexts[name] = link.Master
		}
	}
	return contexts, nil
}
