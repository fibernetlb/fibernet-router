package main

// Both directly assigned Ethernet ports and VLANs have one routing context.
func interfaceRoutingVRF(c Config, name string) string {
 for _,v:=range c.VLANs {if v.Name==name {return v.VRF}}
 for _,v:=range c.Interfaces {if v.Name==name {return v.VRF}}
 return ""
}
func vrfMemberNames(c Config) []string {
 var names []string
 for _,v:=range c.VLANs {if v.VRF!="" {names=append(names,v.Name)}}
 for _,v:=range c.Interfaces {if v.VRF!="" {names=append(names,v.Name)}}
 return names
}
