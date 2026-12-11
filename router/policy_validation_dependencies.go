package main

// A disabled client interface suspends runtime policy selection, not the saved
// rule. Validate its configured return path as it will exist when re-enabled.
// Keep address switches and routing contexts unchanged, so disabling a VLAN
// cannot hide a missing address or an invalid VRF assignment.
func policyReturnValidationConfig(c Config, ingress string) Config {
	if interfaceAvailable(c, ingress) {
		return c
	}
	c.VLANs = append([]VLAN{}, c.VLANs...)
	for i := range c.VLANs {
		if c.VLANs[i].Name == ingress {
			c.VLANs[i].Disabled = false
		}
	}
	c.Interfaces = append([]InterfaceState{}, c.Interfaces...)
	for i := range c.Interfaces {
		if c.Interfaces[i].Name == ingress {
			c.Interfaces[i].Disabled = false
		}
	}
	return c
}
