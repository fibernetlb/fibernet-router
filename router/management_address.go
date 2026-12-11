package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

var originalManagementAddress = Address{Interface: "enp130s0f1", CIDR: "111.1.1.30/24"}

type ManagementAddressOperation struct {
	Address Address `json:"address"`
	Action  string  `json:"action"`
}

func managementAddressCommand(action string, a Address) Command {
	return Command{Args: []string{"ip", "addr", action, a.CIDR, "dev", a.Interface}, ManagementAddress: &ManagementAddressOperation{Address: a, Action: action}}
}

// Replaying a saved rollback after reboot must tolerate the OS having already
// restored the original address, or the provisional address already being gone.
func executeManagementAddress(op ManagementAddressOperation, run func(Command) (string, error)) (string, error) {
	a := op.Address
	p, err := netip.ParsePrefix(a.CIDR)
	if err != nil || !p.Addr().Is4() || !validIface(a.Interface) || (op.Action != "add" && op.Action != "del") {
		return "", errors.New("invalid management address operation")
	}
	raw, err := run(cmd("ip", "-j", "-4", "addr", "show", "dev", a.Interface))
	if err != nil {
		return "", err
	}
	var links []struct {
		Info []struct {
			Local  string `json:"local"`
			Prefix int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if json.Unmarshal([]byte(raw), &links) != nil {
		return "", errors.New("cannot inspect rollback address")
	}
	exists := false
	for _, l := range links {
		for _, v := range l.Info {
			exists = exists || fmt.Sprintf("%s/%d", v.Local, v.Prefix) == a.CIDR
		}
	}
	if exists == (op.Action == "add") {
		return "", nil
	}
	return run(cmd("ip", "addr", op.Action, a.CIDR, "dev", a.Interface))
}
func managementAddress(c Config) Address {
	if c.ManagementAddress != nil {
		return *c.ManagementAddress
	}
	return originalManagementAddress
}
func sameAddress(a, b Address) bool { return a.Interface == b.Interface && a.CIDR == b.CIDR }
func validateManagementAddress(c Config) error {
	if c.ManagementAddress == nil {
		return nil
	}
	a := *c.ManagementAddress
	p, err := netip.ParsePrefix(a.CIDR)
	if err != nil || !validIface(a.Interface) || !p.Addr().Is4() || !ipv4(p.Addr().String()) || p.Addr().IsLinkLocalUnicast() || p.Bits() == 0 || a.Disabled {
		return errors.New("management requires an enabled static unicast IPv4 address and interface")
	}
	if p.Bits() <= 30 {
		n := p.Masked().Addr().As4()
		a4 := p.Addr().As4()
		network := uint32(n[0])<<24 | uint32(n[1])<<16 | uint32(n[2])<<8 | uint32(n[3])
		number := uint32(a4[0])<<24 | uint32(a4[1])<<16 | uint32(a4[2])<<8 | uint32(a4[3])
		if number == network || number == network|(uint32(0xffffffff)>>p.Bits()) {
			return errors.New("management address cannot be a subnet network or broadcast address")
		}
	}
	if c.RouterDefaultRoute != nil && p.Addr().String() == c.RouterDefaultRoute.Gateway {
		return errors.New("management address cannot be the upstream gateway")
	}
	if !interfaceAvailable(c, a.Interface) || interfaceRoutingVRF(c, a.Interface) != "" {
		return errors.New("management interface must be enabled and outside a VRF")
	}
	for _, v := range c.VLANs {
		if v.Name == a.Interface {
			return errors.New("management address changes currently require a physical interface")
		}
	}
	for _, v := range c.Interfaces {
		if v.Name == a.Interface && (v.Disabled || v.VRF != "") {
			return errors.New("management interface cannot be disabled or assigned to a VRF")
		}
	}
	for _, v := range c.Addresses {
		if sameAddress(v, a) {
			return errors.New("management address must be edited using its management entry")
		}
	}
	if len(a.Comment) > 512 {
		return errors.New("management comment exceeds 512 characters")
	}
	return nil
}

// Static OS management remains in Netplan. The committed override is restored
// after network-online at boot; Netplan files and networkd are never rewritten.
// Every address/sysctl mutation has an inverse in the existing rollback journal.
func (e *Engine) managementAddressSteps(c Config) ([]Step, error) {
	if c.ManagementAddress == nil && e.Current.ManagementAddress == nil {
		return nil, nil
	}
	if err := validateManagementAddress(c); err != nil {
		return nil, err
	}
	target := managementAddress(c)
	old := managementAddress(e.Current)
	out, err := e.Run(cmd("ip", "-j", "-4", "addr", "show"))
	if err != nil {
		return nil, err
	}
	var links []struct {
		Name   string   `json:"ifname"`
		Master string   `json:"master"`
		Flags  []string `json:"flags"`
		Type   string   `json:"link_type"`
		Info   []struct {
			Local   string `json:"local"`
			Prefix  int    `json:"prefixlen"`
			Dynamic bool   `json:"dynamic"`
		} `json:"addr_info"`
	}
	if json.Unmarshal([]byte(out), &links) != nil {
		return nil, errors.New("cannot inspect management addresses")
	}
	linkRaw, err := e.Run(cmd("ip", "-j", "-d", "link", "show", "dev", target.Interface))
	if err != nil {
		return nil, err
	}
	var targetLinks []runtimeLink
	if json.Unmarshal([]byte(linkRaw), &targetLinks) != nil || len(targetLinks) != 1 {
		return nil, errors.New("management interface does not exist")
	}
	targetLink := targetLinks[0]
	up := false
	for _, f := range targetLink.Flags {
		up = up || f == "UP"
	}
	if targetLink.Master != "" || !up || targetLink.Type != "ether" {
		return nil, errors.New("management requires an enabled Ethernet interface outside a VRF")
	}
	live := map[string]bool{}
	exists := func(a Address) bool { return live[a.Interface+"|"+a.CIDR] }
	for _, l := range links {
		for _, v := range l.Info {
			a := Address{Interface: l.Name, CIDR: fmt.Sprintf("%s/%d", v.Local, v.Prefix)}
			live[a.Interface+"|"+a.CIDR] = true
			if v.Dynamic && (sameAddress(a, target) || sameAddress(a, old)) {
				return nil, errors.New("management override cannot adopt a DHCP address")
			}
		}
	}
	removals := []Address{}
	for _, a := range []Address{old, originalManagementAddress} {
		if !sameAddress(a, target) && exists(a) {
			seen := false
			for _, r := range removals {
				seen = seen || sameAddress(r, a)
			}
			if !seen {
				removals = append(removals, a)
			}
		}
	}
	if exists(target) && len(removals) == 0 {
		return nil, nil
	}
	if exists(target) && !sameAddress(target, old) && !sameAddress(target, originalManagementAddress) {
		return nil, errors.New("new management address already belongs to another configuration")
	}
	// Preserve reachability of the current or newly selected main default.
	gateway := ""
	if c.RouterDefaultRoute != nil {
		gateway = c.RouterDefaultRoute.Gateway
		if c.RouterDefaultRoute.Interface != target.Interface {
			return nil, errors.New("management and router default must use the same interface")
		}
	} else {
		raw, err := e.Run(cmd("ip", "-j", "-4", "route", "show", "table", "main", "exact", "0.0.0.0/0"))
		if err != nil {
			return nil, err
		}
		route, err := parseRouterDefault(raw)
		if err != nil {
			return nil, err
		}
		if route != nil {
			gateway = route.Gateway
			if route.Interface != target.Interface {
				return nil, errors.New("set the router default interface together with the management address")
			}
		}
	}
	if gateway != "" {
		p, _ := netip.ParsePrefix(target.CIDR)
		g, err := netip.ParseAddr(gateway)
		if err != nil || !p.Contains(g) || g == p.Addr() {
			return nil, errors.New("management subnet must reach the selected router default gateway")
		}
	}
	steps := []Step{}
	add := func(label string, do, undo Command) { steps = append(steps, Step{label, do, undo}) }
	restore := []Step{}
	promoted := map[string]bool{}
	for _, a := range append([]Address{target}, removals...) {
		if promoted[a.Interface] {
			continue
		}
		promoted[a.Interface] = true
		key := "net.ipv4.conf." + a.Interface + ".promote_secondaries"
		value, err := e.Run(cmd("sysctl", "-n", key))
		if err != nil {
			return nil, err
		}
		value = strings.TrimSpace(value)
		if value != "0" && value != "1" {
			return nil, errors.New("cannot inspect secondary-address promotion")
		}
		if value == "0" {
			add("Protect secondary IP addresses during management change", cmd("sysctl", "-w", key+"=1"), cmd("sysctl", "-w", key+"=0"))
			restore = append(restore, Step{"Restore secondary-address promotion setting", cmd("sysctl", "-w", key+"=0"), cmd("sysctl", "-w", key+"=1")})
		}
	}
	if !exists(target) {
		add("Add replacement management IP "+target.CIDR, managementAddressCommand("add", target), managementAddressCommand("del", target))
	}
	for _, a := range removals {
		add("Remove previous management IP "+a.CIDR, managementAddressCommand("del", a), managementAddressCommand("add", a))
	}
	steps = append(steps, restore...)
	return steps, nil
}
func (s *Server) managementHostAllowed(host string) bool {
	if s.Engine == nil {
		return false
	}
	s.Engine.mu.Lock()
	defer s.Engine.mu.Unlock()
	configs := []Config{s.Engine.Current}
	if s.Engine.Pending != nil {
		configs = append(configs, s.Engine.Pending.Previous, s.Engine.Pending.Proposed)
	}
	for _, c := range configs {
		addresses := []Address{managementAddress(c)}
		for _, a := range c.Addresses {
			if !a.Disabled && interfaceAvailable(c, a.Interface) {
				addresses = append(addresses, a)
			}
		}
		for _, a := range addresses {
			p, err := netip.ParsePrefix(a.CIDR)
			if err == nil && p.Addr().Is4() && host == p.Addr().String() {
				return true
			}
		}
	}
	return false
}

func requestHostname(value string) string {
	host, _, err := net.SplitHostPort(value)
	if err != nil {
		return value
	}
	return host
}
