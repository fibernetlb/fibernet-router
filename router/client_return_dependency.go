package main

import (
	"fmt"
	"net/netip"
)

// Evaluate saved return intent independently of a temporarily disabled link.
// Runtime activation still checks the actual interface enable state.
func clientReturnReady(c Config, p VRFClientPolicy) (bool, string) {
	c.VLANs = append([]VLAN{}, c.VLANs...)
	for i := range c.VLANs {
		c.VLANs[i].Disabled = false
	}
	c.Interfaces = append([]InterfaceState{}, c.Interfaces...)
	for i := range c.Interfaces {
		c.Interfaces[i].Disabled = false
	}
	for _, source := range p.Sources {
		prefix, err := netip.ParsePrefix(source)
		if err != nil {
			return false, "Invalid client source subnet"
		}
		iface, gateway, found := mainClientReturnPath(c, prefix)
		if !found || iface != p.Ingress || (gateway != "" && gateway != p.Gateway) {
			return false, fmt.Sprintf("client path %q would lose its return path for %s. In Routing → Static Routes, keep or add an enabled Main-table route covering %s via %s on %s. If you intend to remove this path, first disable %q under VRF & client paths and apply, then retry. Existing client traffic is preserved until a valid change is applied.", p.Name, source, source, p.Gateway, p.Ingress, p.Name)
		}
	}
	return true, ""
}
func clientPathStates(c Config) map[string]routingRuleState {
	out := map[string]routingRuleState{}
	for _, p := range c.VRFClients {
		state := routingRuleState{Interface: p.Ingress}
		if ok, reason := clientReturnReady(c, p); !ok {
			state.Reason = reason
		} else if !p.SteeringEnabled {
			state.Reason = "Prepared / disabled"
		} else if !clientSteeringActive(c, p) {
			state.Reason = "Client or provider interface is disabled"
		} else {
			state.Active = true
		}
		out[p.Name] = state
	}
	return out
}
