package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
)

// The main-table default is separate from additional static routes and BGP VRFs.
// The existing apply journal restores its exact previous gateway on rollback;
// natdeck-restore reapplies the committed choice after the OS network is ready.
type RouterDefaultRoute struct {
	ItemNotes
	Gateway   string `json:"gateway"`
	Interface string `json:"interface"`
	Metric    int    `json:"metric"`
}

func validateRouterDefault(c Config) error {
	r := c.RouterDefaultRoute
	if r == nil {
		return nil
	}
	if !ipv4(r.Gateway) || !validIface(r.Interface) || r.Metric < 0 || r.Metric > 65535 {
		return errors.New("router default requires an IPv4 gateway, interface and metric 0–65535")
	}
	if len(r.Comment) > 512 {
		return errors.New("router default comment exceeds 512 characters")
	}
	if !interfaceAvailable(c, r.Interface) {
		return errors.New("router default interface must be enabled")
	}
	if interfaceRoutingVRF(c, r.Interface) != "" {
		return errors.New("router main default requires an interface outside a VRF")
	}
	return nil
}

type liveRouterDefault struct {
	Gateway   string   `json:"gateway"`
	Interface string   `json:"dev"`
	Metric    int      `json:"metric"`
	Protocol  any      `json:"protocol"`
	Source    string   `json:"prefsrc"`
	Flags     []string `json:"flags"`
}

func parseRouterDefault(raw string) (*liveRouterDefault, error) {
	var rows []map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &rows) != nil {
		return nil, errors.New("cannot inspect the router main default")
	}
	if len(rows) == 0 {
		return nil, nil
	}
	if len(rows) != 1 {
		return nil, errors.New("multiple main default routes exist; select a single primary default before using this editor")
	}
	allowed := map[string]bool{"dst": true, "gateway": true, "dev": true, "metric": true, "protocol": true, "prefsrc": true, "flags": true, "scope": true, "type": true, "table": true}
	for name := range rows[0] {
		if !allowed[name] {
			return nil, fmt.Errorf("main default uses unsupported %s attributes; existing route preserved", name)
		}
	}
	encoded, _ := json.Marshal(rows[0])
	var route liveRouterDefault
	if json.Unmarshal(encoded, &route) != nil {
		return nil, errors.New("invalid main default data")
	}
	protocol := fmt.Sprint(route.Protocol)
	if protocol != "static" && protocol != "boot" && protocol != "242" && protocol != "4" && protocol != "3" {
		return nil, errors.New("main default is managed by DHCP or a routing daemon; edit its owning service")
	}
	if !ipv4(route.Gateway) || !validIface(route.Interface) || route.Metric < 0 || route.Metric > 65535 {
		return nil, errors.New("only a single IPv4 gateway default can be edited here")
	}
	if route.Source != "" && !ipv4(route.Source) {
		return nil, errors.New("invalid default-route source")
	}
	for _, flag := range route.Flags {
		if flag != "onlink" && flag != "linkdown" {
			return nil, errors.New("main default has unsupported next-hop flags; preserved")
		}
	}
	return &route, nil
}
func routerDefaultCommand(verb string, r liveRouterDefault) Command {
	args := []string{"ip", "-4", "route", verb, "table", "main", "default", "via", r.Gateway, "dev", r.Interface, "metric", strconv.Itoa(r.Metric), "proto", fmt.Sprint(r.Protocol)}
	if r.Source != "" {
		args = append(args, "src", r.Source)
	}
	for _, flag := range r.Flags {
		if flag == "onlink" {
			args = append(args, "onlink")
		}
	}
	return cmd(args...)
}
func (e *Engine) validateRouterDefaultGateway(c Config, r RouterDefaultRoute) error {
	// Use desired addresses as well as live addresses, so a gateway on a newly
	// created main-table VLAN can be validated before that interface exists.
	prefixes := []string{}
	if c.ManagementAddress != nil && c.ManagementAddress.Interface == r.Interface {
		prefixes = append(prefixes, c.ManagementAddress.CIDR)
	}
	for _, a := range c.Addresses {
		if !a.Disabled && a.Interface == r.Interface {
			prefixes = append(prefixes, a.CIDR)
		}
	}
	out, err := e.Run(cmd("ip", "-j", "-4", "addr", "show", "dev", r.Interface))
	if err == nil {
		var links []struct {
			Master    string   `json:"master"`
			Flags     []string `json:"flags"`
			Addresses []struct {
				Local  string `json:"local"`
				Prefix int    `json:"prefixlen"`
			} `json:"addr_info"`
		}
		if json.Unmarshal([]byte(out), &links) != nil {
			return errors.New("cannot inspect default-route interface addresses")
		}
		for _, link := range links {
			if link.Master != "" && interfaceRoutingVRF(c, r.Interface) == "" {
				return errors.New("selected interface belongs to another routing context")
			}
			for _, a := range link.Addresses {
				text := fmt.Sprintf("%s/%d", a.Local, a.Prefix)
				removed := false
				for _, old := range e.Current.Addresses {
					if old.Interface == r.Interface && old.CIDR == text && !old.Disabled {
						removed = true
						for _, next := range c.Addresses {
							if next.Interface == r.Interface && next.CIDR == text && !next.Disabled {
								removed = false
							}
						}
					}
				}
				if !removed {
					prefixes = append(prefixes, text)
				}
			}
		}
	}
	gateway, _ := netip.ParseAddr(r.Gateway)
	onlink := false
	for _, text := range prefixes {
		p, err := netip.ParsePrefix(text)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		if p.Addr() == gateway {
			return errors.New("gateway must not be the router's own address")
		}
		network := p.Masked()
		if !network.Contains(gateway) {
			continue
		}
		if p.Bits() <= 30 {
			bytes := network.Addr().As4()
			broadcast := uint32(bytes[0])<<24 | uint32(bytes[1])<<16 | uint32(bytes[2])<<8 | uint32(bytes[3])
			broadcast |= uint32(0xffffffff) >> p.Bits()
			g := gateway.As4()
			n := uint32(g[0])<<24 | uint32(g[1])<<16 | uint32(g[2])<<8 | uint32(g[3])
			if gateway == network.Addr() || n == broadcast {
				return errors.New("gateway cannot be the subnet network or broadcast address")
			}
		}
		onlink = true
	}
	if !onlink {
		return errors.New("gateway must be reachable on an IPv4 subnet assigned to the selected interface")
	}
	return nil
}
func (e *Engine) routerDefaultSteps(c Config) ([]Step, error) {
	if c.RouterDefaultRoute == nil {
		if e.Current.RouterDefaultRoute != nil {
			return nil, errors.New("retain or edit the router default; removing the main default is not supported")
		}
		return nil, nil
	}
	r := c.RouterDefaultRoute
	if err := validateRouterDefault(c); err != nil {
		return nil, err
	}
	if err := e.validateRouterDefaultGateway(c, *r); err != nil {
		return nil, err
	}
	out, err := e.Run(cmd("ip", "-j", "-4", "route", "show", "table", "main", "exact", "0.0.0.0/0"))
	if err != nil {
		return nil, err
	}
	old, err := parseRouterDefault(out)
	if err != nil {
		return nil, err
	}
	next := liveRouterDefault{Gateway: r.Gateway, Interface: r.Interface, Metric: r.Metric, Protocol: "242"}
	if old != nil && old.Gateway == r.Gateway && old.Interface == r.Interface && old.Metric == r.Metric {
		return nil, nil
	}
	if old == nil {
		return []Step{{"Add router main default", routerDefaultCommand("add", next), routerDefaultCommand("del", next)}}, nil
	}
	// Interactive edits must retain a usable rollback path. Boot restoration
	// reapplies an already committed choice: an obsolete OS gateway may now be
	// our management address, or its previous subnet may be intentionally gone.
	// The desired gateway and the existing route's ownership were validated above.
	if e.restorePolicyOwner == nil {
		if !interfaceAvailable(c, old.Interface) {
			return nil, errors.New("change the default route before disabling its previous interface")
		}
		if err = e.validateRouterDefaultGateway(c, RouterDefaultRoute{Gateway: old.Gateway, Interface: old.Interface, Metric: old.Metric}); err != nil {
			return nil, errors.New("preserve the previous default's interface and gateway subnet until this change is confirmed")
		}
	}
	if old.Metric == next.Metric {
		return []Step{{"Change router main default", routerDefaultCommand("replace", next), routerDefaultCommand("replace", *old)}}, nil
	}
	// Install the replacement first; undo restores the old default before deleting
	// the replacement. There is always a default during either direction.
	return []Step{{"Add replacement router default", routerDefaultCommand("add", next), routerDefaultCommand("del", next)}, {"Remove previous router default", routerDefaultCommand("del", *old), routerDefaultCommand("add", *old)}}, nil
}
