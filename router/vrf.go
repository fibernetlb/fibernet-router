package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type VRF struct {
	ItemNotes

	Name  string `json:"name"`
	Table int    `json:"table"`
}
type vrfLink struct {
	Name   string   `json:"ifname"`
	Master string   `json:"master"`
	Flags  []string `json:"flags"`
	Info   struct {
		Kind string `json:"info_kind"`
		Data struct {
			Table int `json:"table"`
		} `json:"info_data"`
	} `json:"linkinfo"`
}

func configuredVRF(c Config, name string) (VRF, bool) {
	for _, v := range c.VRFs {
		if v.Name == name {
			return v, true
		}
	}
	return VRF{}, false
}
func validateVRFs(c Config) error {
	if len(c.VRFs) > 16 {
		return errors.New("at most 16 managed VRFs")
	}
	names := map[string]bool{}
	tables := map[int]bool{}
	for _, v := range c.VRFs {
		if !validIface(v.Name) || v.Name == "lo" || v.Name == "default" || v.Name == "all" || names[v.Name] || v.Table < 100 || v.Table > 19999 || v.Table >= 253 && v.Table <= 255 || tables[v.Table] {
			return errors.New("VRFs need unique interface names and unique tables 100–19999, excluding 253–255")
		}
		names[v.Name] = true
		tables[v.Table] = true
	}
	for _, p := range c.PolicyTables {
		if tables[p.ID] {
			return errors.New("VRF table ID conflicts with a policy routing table")
		}
	}
	for _, v := range c.VLANs {
		if names[v.Name] || names[v.Parent] {
			return errors.New("VRF interface cannot be a VLAN name or VLAN parent")
		}
		if v.VRF != "" && !names[v.VRF] {
			return errors.New("VLAN references an unknown managed VRF")
		}
	}
	for _, r := range c.Routes {
		if r.VRF != "" && !names[r.VRF] {
			return errors.New("route references an unknown managed VRF")
		}
		if r.Type != "blackhole" && interfaceRoutingVRF(c, r.Interface) != r.VRF {
			return errors.New("static route routing context must match its interface VRF")
		}
	}
	for _, name := range vrfMemberNames(c) {
		v := VLAN{Name: name}
		if c.NAT.Enabled && (c.NAT.WAN == v.Name || c.NAT.LAN == v.Name) {
			return errors.New("VRF interface cannot be used by main-table NAT")
		}
		for _, p := range c.PolicyTables {
			if p.Interface == v.Name {
				return errors.New("VRF interface cannot be used by a main-table policy routing table")
			}
		}
		for _, p := range allPolicyRules(c) {
			if p.Ingress == v.Name {
				return errors.New("VRF client ingress policy requires a separate reviewed routing design")
			}
		}
	}
	return nil
}

func (e *Engine) readVRFLinks() ([]vrfLink, error) {
	out, err := e.Run(cmd("ip", "-j", "-d", "link", "show"))
	if err != nil {
		return nil, err
	}
	var links []vrfLink
	err = json.Unmarshal([]byte(out), &links)
	return links, err
}
func containsFlag(flags []string, want string) bool {
	for _, f := range flags {
		if f == want {
			return true
		}
	}
	return false
}
func vrfDefault(verb string, v VRF) Command {
	return cmd("ip", "route", verb, "table", strconv.Itoa(v.Table), "unreachable", "default", "metric", "4278198272", "proto", "243")
}
func (e *Engine) vrfSteps(c Config) ([]Step, []Step, error) {
	if len(c.VRFs) == 0 && len(e.Current.VRFs) == 0 {
		return nil, nil, nil
	}
	links, err := e.readVRFLinks()
	if err != nil {
		return nil, nil, err
	}
	var before, after []Step
	for _, v := range c.VRFs {
		old, owned := configuredVRF(e.Current, v.Name)
		if owned && old.Table != v.Table {
			return nil, nil, errors.New("VRF table IDs are immutable; remove references and recreate the VRF")
		}
		exists := false
		for _, l := range links {
			if l.Name == v.Name {
				exists = true
				if !owned || l.Info.Kind != "vrf" || l.Info.Data.Table != v.Table {
					return nil, nil, errors.New("VRF exists outside managed configuration or has changed")
				}
			} else if l.Info.Kind == "vrf" && l.Info.Data.Table == v.Table {
				return nil, nil, errors.New("VRF table is already used by another VRF")
			}
		}

		if exists {
			for _, l := range links {
				if l.Name == v.Name && !containsFlag(l.Flags, "UP") {
					before = append(before, Step{"Bring up VRF " + v.Name, cmd("ip", "link", "set", "dev", v.Name, "up"), cmd("ip", "link", "set", "dev", v.Name, "down")})
				}
			}
			out, err := e.Run(cmd("ip", "-j", "-4", "route", "show", "table", strconv.Itoa(v.Table), "exact", "0.0.0.0/0"))
			if err != nil {
				return nil, nil, err
			}
			var routes []struct {
				Type     string `json:"type"`
				Metric   int    `json:"metric"`
				Protocol any    `json:"protocol"`
			}
			if err = json.Unmarshal([]byte(out), &routes); err != nil {
				return nil, nil, err
			}
			barrier := false
			for _, r := range routes {
				if r.Type == "unreachable" && r.Metric == 4278198272 {
					if fmt.Sprint(r.Protocol) != "243" {
						return nil, nil, errors.New("VRF fallback barrier belongs to another owner")
					}
					barrier = true
				}
			}
			if !barrier {
				before = append(before, Step{"Install VRF fallback barrier " + v.Name, vrfDefault("add", v), vrfDefault("del", v)})
			}
		}
		if !exists {
			out, _ := e.Run(cmd("ip", "-j", "-4", "route", "show", "table", strconv.Itoa(v.Table)))
			var routes []json.RawMessage
			if json.Unmarshal([]byte(out), &routes) == nil && len(routes) > 0 {
				return nil, nil, errors.New("VRF routing table already contains unmanaged routes")
			}
			before = append(before, Step{"Create VRF " + v.Name, cmd("ip", "link", "add", v.Name, "type", "vrf", "table", strconv.Itoa(v.Table)), cmd("ip", "link", "delete", "dev", v.Name)}, Step{"Bring up VRF " + v.Name, cmd("ip", "link", "set", "dev", v.Name, "up"), cmd("ip", "link", "set", "dev", v.Name, "down")}, Step{"Install VRF fallback barrier " + v.Name, vrfDefault("add", v), vrfDefault("del", v)})
		}
	}
	for _, v := range e.Current.VRFs {
		if _, keep := configuredVRF(c, v.Name); keep {
			continue
		}
		for _, b := range c.BGP.Instances {
			if b.VRF == v.Name {
				return nil, nil, errors.New("remove BGP references before removing a VRF")
			}
		}
		for _, l := range links {
			if l.Master == v.Name {
				retained := false
				for _, n := range c.VLANs {
					if n.Name == l.Name && n.VRF == "" {
						retained = true
					}
				}
				oldManaged := false
				for _, n := range e.Current.VLANs {
					if n.Name == l.Name {
						oldManaged = true
					}
				}
				for _, n := range e.Current.Interfaces {
					if n.Name == l.Name && n.VRF == v.Name {
						oldManaged = true
					}
				}
				if !oldManaged && !retained {
					return nil, nil, errors.New("VRF contains unmanaged interfaces")
				}
			}
		}
		after = append(after, Step{"Remove VRF fallback barrier " + v.Name, vrfDefault("del", v), vrfDefault("add", v)}, Step{"Remove VRF " + v.Name, cmd("ip", "link", "delete", "dev", v.Name), Command{Sequence: []Command{cmd("ip", "link", "add", v.Name, "type", "vrf", "table", strconv.Itoa(v.Table)), cmd("ip", "link", "set", "dev", v.Name, "up")}}})
	}
	return before, after, nil
}

func (e *Engine) vlanVRFStep(v VLAN, old VLAN, owned bool, c Config) (*Step, error) {
	if v.VRF == old.VRF {
		if owned && v.VRF != "" {
			links, err := e.readVRFLinks()
			if err != nil {
				return nil, err
			}
			found := false
			for _, l := range links {
				if l.Name == v.Name {
					found = true
					if l.Master != v.VRF {
						return nil, errors.New("Interface routing context drifted from saved configuration")
					}
				}
			}
			if !found {
				return nil, errors.New("managed interface missing")
			}
		}
		return nil, nil
	}
	for _, r := range e.Current.Routes {
		if !r.Disabled && r.Interface == v.Name {
			return nil, errors.New("remove or disable dependent static routes before changing an interface VRF")
		}
	}
	if owned {
		if e.Current.BGP.Enabled {
			for _, n := range e.Current.BGP.Neighbors {
				if n.Disabled {
					continue
				}
				enabled := !e.Current.BGP.DefaultDisabled
				if n.Instance != "" {
					enabled = false
					for _, b := range e.Current.BGP.Instances {
						if b.Name == n.Instance {
							enabled = !b.Disabled
						}
					}
				}
				if !enabled {
					continue
				}
				for _, a := range e.Current.Addresses {
					if a.Interface == v.Name && (n.UpdateSource == v.Name || n.UpdateSource == strings.Split(a.CIDR, "/")[0]) {
						return nil, errors.New("disable dependent BGP instance before moving its transport interface")
					}
				}
			}
		}
		links, err := e.readVRFLinks()
		if err != nil {
			return nil, err
		}
		found := false
		for _, l := range links {
			if l.Name == v.Name {
				found = true
				if l.Master != old.VRF {
					return nil, errors.New("Interface routing context drifted from saved configuration")
				}
			}
		}
		if !found {
			return nil, errors.New("managed interface missing")
		}
		for _, a := range c.Addresses {
			if a.Interface == v.Name {
				for _, p := range protectedIPs {
					if strings.Split(a.CIDR, "/")[0] == p {
						return nil, errors.New("management address cannot move into a VRF")
					}
				}
			}
		}
		out, err := e.Run(cmd("ip", "-j", "-4", "route", "show", "table", "all", "dev", v.Name))
		if err != nil {
			return nil, err
		}
		var routes []struct {
			Protocol any `json:"protocol"`
		}
		if err = json.Unmarshal([]byte(out), &routes); err != nil {
			return nil, err
		}
		for _, r := range routes {
			if fmt.Sprint(r.Protocol) != "kernel" {
				return nil, errors.New("Interface has non-connected routes; stop dependent routing before changing its VRF")
			}
		}
		ip6, err := e.Run(cmd("ip", "-j", "-6", "addr", "show", "dev", v.Name, "scope", "global"))
		if err != nil {
			return nil, err
		}
		var a6 []struct {
			Addresses []json.RawMessage `json:"addr_info"`
		}
		if err = json.Unmarshal([]byte(ip6), &a6); err != nil {
			return nil, err
		}
		for _, a := range a6 {
			if len(a.Addresses) > 0 {
				return nil, errors.New("IPv6 global addresses require explicit VRF migration")
			}
		}
	}
	bind := func(name string) Command {
		if name == "" {
			return cmd("ip", "link", "set", "dev", v.Name, "nomaster")
		}
		return cmd("ip", "link", "set", "dev", v.Name, "master", name)
	}
	step := Step{"Set routing context on " + v.Name, bind(v.VRF), bind(old.VRF)}
	return &step, nil
}

func (e *Engine) restoreVRFInventory(desired Config, actual *Config) error {
	if len(desired.VRFs) == 0 {
		return nil
	}
	links, err := e.readVRFLinks()
	if err != nil {
		return err
	}
	for _, v := range desired.VRFs {
		for _, l := range links {
			if l.Name == v.Name {
				if l.Info.Kind != "vrf" || l.Info.Data.Table != v.Table {
					return errors.New("managed VRF identity changed")
				}
			}
		}
		actual.VRFs = append(actual.VRFs, v)
	}
	return nil
}
