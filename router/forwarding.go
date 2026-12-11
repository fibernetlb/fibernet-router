package main

import (
	"fmt"
	"strings"
)

func (e *Engine) forwardingSteps(c Config) ([]Step, error) {
	wanted, frrReload := forwardingWanted(c), e.frrNeedsReload(c)
	if !wanted && !frrReload {
		return nil, nil
	}
	keys := [][2]string{}
	if wanted {
		keys = append(keys, [2]string{"net.ipv4.conf.all.send_redirects", "0"})
	}
	added := map[string]bool{}
	addInterface := func(name string, policy bool) {
		if name == "" {
			return
		}
		key := "net/ipv4/conf/" + name + "/send_redirects"
		if !added[key] {
			keys = append(keys, [2]string{key, "0"})
			added[key] = true
		}
		if policy {
			key = "net/ipv4/conf/" + name + "/rp_filter"
			if !added[key] {
				keys = append(keys, [2]string{key, "2"})
				added[key] = true
			}
		}
	}
	for _, r := range c.DestinationNATRules {
		if !r.Disabled {
			for _, iface := range r.Ingress {
				if interfaceAvailable(c, iface) {
					addInterface(iface, true)
				}
			}
		}
	}
	for _, r := range c.SourceNATRules {
		if !r.Disabled {
			addInterface(r.Ingress, true)
			for _, iface := range r.Egress {
				if interfaceAvailable(c, iface) {
					addInterface(iface, true)
				}
			}
		}
	}
	if c.NAT.Enabled {
		addInterface(c.NAT.LAN, false)
		addInterface(c.NAT.WAN, false)
	}
	for _, r := range activePolicy(c) {
		addInterface(r.Ingress, true)
		for _, t := range allPolicyTables(c) {
			if t.ID == r.TableID {
				addInterface(t.Interface, true)
			}
		}
	}
	tables := routingTableIndex(c)
	for _, rule := range c.RoutingRules {
		r, state := runtimeRoutingRule(c, rule, tables)
		if !state.Active {
			continue
		}
		addInterface(r.Ingress, true)
		addInterface(tables[r.TableID].Interface, true)
		if r.Ingress == "" {
			for _, a := range c.Addresses {
				if !a.Disabled && interfaceAvailable(c, a.Interface) {
					addInterface(a.Interface, true)
				}
			}
		}
	}
	for _, p := range c.VRFClients {
		addInterface(p.Ingress, true)
	}
	for _, name := range vrfMemberNames(c) {
		addInterface(name, true)
	}
	out, err := e.Run(cmd("sysctl", "-n", "net.ipv4.ip_forward"))
	if err != nil {
		return nil, err
	}
	oldForward := strings.TrimSpace(out)
	changed := wanted && oldForward != "1"
	oldValues := make([]string, len(keys))
	for i, kv := range keys {
		out, err = e.Run(cmd("sysctl", "-n", kv[0]))
		if err != nil {
			planned := false
			for _, v := range c.VLANs {
				if strings.HasPrefix(kv[0], "net/ipv4/conf/"+v.Name+"/") {
					if _, owned := findVLAN(e.Current.VLANs, v); !owned {
						planned = true
					}
				}
			}
			if !planned {
				return nil, err
			}
			setting := kv[0][strings.LastIndex(kv[0], "/")+1:]
			out, err = e.Run(cmd("sysctl", "-n", "net.ipv4.conf.default."+setting))
			if err != nil {
				return nil, err
			}
		}
		oldValues[i] = strings.TrimSpace(out)
	}
	steps := []Step{}
	if changed || frrReload {
		undo := Command{Sequence: []Command{cmd("sysctl", "-w", "net.ipv4.ip_forward="+oldForward)}}
		// ip_forward changes reset IPv4 sysctls, so restore these values AFTER undoing it.
		for i, kv := range keys {
			undo.Sequence = append(undo.Sequence, cmd("sysctl", "-w", kv[0]+"="+oldValues[i]))
		}
		operation := Command{}
		description := "Preserve kernel forwarding state for FRR rollback"
		if changed {
			operation = cmd("sysctl", "-w", "net.ipv4.ip_forward=1")
			description = "Enable IPv4 forwarding"
		}
		steps = append(steps, Step{Description: description, Do: operation, Undo: undo})
	}
	for i, kv := range keys {
		if changed || oldValues[i] != kv[1] {
			undo := cmd("sysctl", "-w", kv[0]+"="+oldValues[i])
			if changed || frrReload {
				undo = Command{}
			}
			steps = append(steps, Step{Description: fmt.Sprintf("Set %s=%s", kv[0], kv[1]), Do: cmd("sysctl", "-w", kv[0]+"="+kv[1]), Undo: undo})
		}
	}
	return steps, nil
}

func (e *Engine) frrNeedsReload(c Config) bool {
	return (!sameWithoutItemNotes(c.BGP, e.Current.BGP) && (c.BGP.Enabled || e.Current.BGP.Enabled)) || (e.ManageFRR && ((!sameWithoutItemNotes(c.NAT, e.Current.NAT) && (c.NAT.FirewallManaged || e.Current.NAT.FirewallManaged)) || forwardingWanted(c) != forwardingWanted(e.Current)))
}
