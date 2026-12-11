package main

// Saved enable switches express intent. Runtime dependencies are suspended while
// their managed VLAN is down, without rewriting any dependent saved switches.
func interfaceAvailable(c Config, name string) bool {
	for _, v := range c.VLANs {
		if v.Name == name && v.Disabled {
			return false
		}
	}
	for _, v := range c.Interfaces {
		if v.Name == name && v.Disabled {
			return false
		}
	}
	return true
}
func effectivePolicyTable(c Config, t PolicyTable) PolicyTable {
	t = automaticPolicyTable(c, t)
	t.Disabled = t.Disabled || !interfaceAvailable(c, t.Interface)
	return t
}
func clientSteeringActive(c Config, p VRFClientPolicy) bool {
	if ready, _ := clientReturnReady(c, p); !ready {
		return false
	}
	if !p.SteeringEnabled || !interfaceAvailable(c, p.Ingress) {
		return false
	}
	if p.DefaultInterface != "" {
		return interfaceAvailable(c, p.DefaultInterface)
	}
	found, available := false, false
	for _, name := range vrfMemberNames(c) {
		if interfaceRoutingVRF(c, name) == p.VRF {
			found = true
			available = available || interfaceAvailable(c, name)
		}
	}
	return !found || available
}
func clientOwnedObjects(c Config) (map[string]clientRoute, map[string]clientRule) {
	c.VLANs = append([]VLAN{}, c.VLANs...)
	for i := range c.VLANs {
		c.VLANs[i].Disabled = false
	}
	c.Interfaces = append([]InterfaceState{}, c.Interfaces...)
	for i := range c.Interfaces {
		c.Interfaces[i].Disabled = false
	}
	return clientObjects(c)
}

// Suspending a link must not change global forwarding or reload FRR.
func policyForwardingIntent(c Config) bool {
	for _, r := range allPolicyRules(c) {
		if !r.Disabled && r.VRF != "" {
			return true
		}
	}
	for _, r := range allPolicyRules(c) {
		if !r.Disabled {
			for _, t := range allPolicyTables(c) {
				if t.ID == r.TableID && !t.Disabled {
					return true
				}
			}
		}
	}
	return false
}
