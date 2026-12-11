package main

import (
	"errors"
	"fmt"
)

func providerDefaults(c Config) map[string]bool {
	result := map[string]bool{}
	for _, r := range c.Routes {
		if r.VRF != "" && r.Destination == "0.0.0.0/0" && !r.Disabled && r.Type == "" && interfaceAvailable(c, r.Interface) {
			result[r.VRF] = true
		}
	}
	for _, p := range c.VRFClients {
		if p.DefaultGateway != "" && interfaceAvailable(c, p.DefaultInterface) {
			result[p.VRF] = true
		}
	}
	return result
}
func (e *Engine) protectProviderDefaults(c Config) error {
	old, next := providerDefaults(e.Current), providerDefaults(c)
	for vrf := range old {
		if next[vrf] {
			continue
		}
		used := false
		for _, r := range activePolicy(c) {
			if r.VRF == vrf {
				used = true
			}
		}
		for _, p := range c.VRFClients {
			if p.VRF == vrf && clientSteeringActive(c, p) {
				used = true
			}
		}
		if used {
			return errors.New(fmt.Sprintf("Provider %s is still used by enabled routing or Source NAT rules. Keep or add its default route under Routing → Static Routes (destination 0.0.0.0/0, routing context %s) before removing this item. Disable dependent rules first only if you intend to stop that provider.", vrf, vrf))
		}
	}
	return nil
}
