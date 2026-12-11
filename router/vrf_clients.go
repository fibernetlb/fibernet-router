package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

type VRFClientPolicy struct {
	ItemNotes

	DefaultGateway   string   `json:"defaultGateway,omitempty"`
	DefaultInterface string   `json:"defaultInterface,omitempty"`
	Name             string   `json:"name"`
	VRF              string   `json:"vrf"`
	Ingress          string   `json:"ingress"`
	Gateway          string   `json:"gateway"`
	Sources          []string `json:"sources"`
	Priority         int      `json:"priority"`
	SteeringEnabled  bool     `json:"steeringEnabled"`
}

func validateVRFClients(c Config) error {
	if len(c.VRFClients) > 0 && c.NAT.FlowOffload {
		return errors.New("disable software flow offload before preparing VRF client routing")
	}
	if len(c.VRFClients) > 8 {
		return errors.New("at most 8 VRF client policies")
	}
	names := map[string]bool{}
	priorities := map[int]bool{}
	staticDefaults := map[string]bool{}
	sourceNetworks := map[string][]netip.Prefix{}
	vrfNetworks := map[string][]netip.Prefix{}
	for _, p := range c.VRFClients {
		if p.Name == "" || !validVLANLabel(p.Name) || strings.TrimSpace(p.Name) != p.Name || names[p.Name] || !validIface(p.Ingress) || !ipv4(p.Gateway) || p.Priority < 11000 || p.Priority > 29998 || priorities[p.Priority] || priorities[p.Priority+1] || len(p.Sources) == 0 || len(p.Sources) > 32 {
			return errors.New("VRF client policy requires a unique name, valid ingress/gateway, 1ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ32 sources and unused priority pair 11000ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ29999")
		}
		names[p.Name] = true
		priorities[p.Priority] = true
		priorities[p.Priority+1] = true
		if _, ok := configuredVRF(c, p.VRF); !ok {
			return errors.New("VRF client policy references unknown managed VRF")
		}
		if interfaceRoutingVRF(c, p.Ingress) != "" {
			return errors.New("VRF client ingress must remain in the main routing context")
		}
		for _, r := range c.PolicyTables {
			if !r.Disabled && 10000+r.ID >= p.Priority {
				return errors.New("existing policy rules must run before VRF client steering")
			}
		}

		if p.DefaultGateway != "" || p.DefaultInterface != "" {
			if !ipv4(p.DefaultGateway) || !validIface(p.DefaultInterface) || staticDefaults[p.VRF] {
				return errors.New("static VRF default requires one valid gateway/interface pair per VRF")
			}
			staticDefaults[p.VRF] = true
			if interfaceRoutingVRF(c, p.DefaultInterface) != p.VRF {
				return errors.New("static default egress must be an interface in the selected VRF")
			}
			reachable := false
			gw, _ := netip.ParseAddr(p.DefaultGateway)
			for _, a := range c.Addresses {
				if a.Interface == p.DefaultInterface && !a.Disabled {
					network, err := netip.ParsePrefix(a.CIDR)
					if err == nil && network.Contains(gw) && network.Addr() != gw {
						reachable = true
					}
				}
			}
			if !reachable {
				return errors.New("static VRF gateway must be covered by an enabled transport address")
			}
		}
		sources := map[string]bool{}
		for _, source := range p.Sources {
			if !prefix(source, false) || source == "0.0.0.0/0" || sources[source] {
				return errors.New("VRF client sources must be unique canonical specific IPv4 prefixes")
			}
			sources[source] = true
			network, _ := netip.ParsePrefix(source)
			for _, other := range sourceNetworks[p.Ingress] {
				if p.SteeringEnabled && network.Overlaps(other) {
					return errors.New("VRF client sources cannot overlap on the same ingress")
				}
			}
			if p.SteeringEnabled {
				sourceNetworks[p.Ingress] = append(sourceNetworks[p.Ingress], network)
			}
			for _, other := range vrfNetworks[p.VRF] {
				if network.Overlaps(other) {
					return errors.New("VRF client return networks cannot overlap in the same VRF")
				}
			}
			vrfNetworks[p.VRF] = append(vrfNetworks[p.VRF], network)
			for _, ip := range protectedIPs {
				a, _ := netip.ParseAddr(ip)
				if network.Contains(a) {
					return errors.New("VRF client steering cannot include management addresses")
				}
			}

		}
		if ready, reason := clientReturnReady(c, p); p.SteeringEnabled && !ready {
			return errors.New(reason)
		}
	}
	return nil
}

type clientRoute struct {
	Table                      int
	Prefix, Gateway, Interface string
}

func (r clientRoute) key() string { return fmt.Sprintf("%d/%s", r.Table, r.Prefix) }
func (r clientRoute) command(verb string) Command {
	if r.Gateway == "" {
		return cmd("ip", "route", verb, "table", strconv.Itoa(r.Table), r.Prefix, "dev", r.Interface, "scope", "link", "metric", "100", "proto", "244")
	}
	return cmd("ip", "route", verb, "table", strconv.Itoa(r.Table), r.Prefix, "via", r.Gateway, "dev", r.Interface, "onlink", "metric", "100", "proto", "244")
}

type clientRule struct {
	Priority, Table int
	Source, Ingress string
	Main            bool
}

func (r clientRule) key() string {
	return fmt.Sprintf("%d/%d/%s/%s/%v", r.Priority, r.Table, r.Source, r.Ingress, r.Main)
}
func (r clientRule) command(verb string) Command {
	table := strconv.Itoa(r.Table)
	args := []string{"ip", "rule", verb, "priority", strconv.Itoa(r.Priority), "from", r.Source, "iif", r.Ingress, "lookup", table}
	if r.Main {
		args = append(args, "suppress_prefixlength", "0")
	}
	args = append(args, "protocol", "244")
	return cmd(args...)
}
func clientObjects(c Config) (map[string]clientRoute, map[string]clientRule) {
	routes := map[string]clientRoute{}
	rules := map[string]clientRule{}
	for _, p := range c.VRFClients {
		v, _ := configuredVRF(c, p.VRF)
		if p.DefaultGateway != "" {
			if interfaceRoutingVRF(c, p.DefaultInterface) == p.VRF && interfaceAvailable(c, p.DefaultInterface) {
				r := clientRoute{v.Table, "0.0.0.0/0", p.DefaultGateway, p.DefaultInterface}
				routes[r.key()] = r
			}
		}
		if ready, _ := clientReturnReady(c, p); !ready {
			continue
		}
		for _, source := range p.Sources {
			if !interfaceAvailable(c, p.Ingress) {
				continue
			}
			gateway := p.Gateway
			if prefix, err := netip.ParsePrefix(source); err == nil {
				if iface, nextHop, found := mainClientReturnPath(c, prefix); found && iface == p.Ingress && nextHop == "" {
					gateway = ""
				}
			}
			r := clientRoute{v.Table, source, gateway, p.Ingress}
			routes[r.key()] = r
			if clientSteeringActive(c, p) {
				a := clientRule{p.Priority, 254, source, p.Ingress, true}
				b := clientRule{p.Priority + 1, v.Table, source, p.Ingress, false}
				rules[a.key()] = a
				rules[b.key()] = b
			}
		}
	}
	for _, p := range activePolicy(c) {
		if p.VRF != "" {
			extra, _ := vrfPolicyReturns(c, p)
			for _, r := range extra {
				routes[r.key()] = r
			}
		}
	}
	return routes, rules
}
func (e *Engine) vrfClientSteps(c Config) ([]Step, error) {
	if len(c.VRFClients) == 0 && len(e.Current.VRFClients) == 0 && !hasVRFPolicy(c) && !hasVRFPolicy(e.Current) {
		return nil, nil
	}
	desiredRoutes, desiredRules := clientObjects(c)
	owner := e.Current
	if e.restorePolicyOwner != nil {
		owner = *e.restorePolicyOwner
	}
	oldRoutes, oldRules := clientOwnedObjects(owner)
	out, err := e.Run(cmd("ip", "-j", "-4", "route", "show", "table", "all", "proto", "244"))
	if err != nil {
		return nil, err
	}
	var rr []struct {
		Table   any    `json:"table"`
		Dst     string `json:"dst"`
		Gateway string `json:"gateway"`
		Dev     string `json:"dev"`
		Metric  int    `json:"metric"`
	}
	if err = json.Unmarshal([]byte(out), &rr); err != nil {
		return nil, err
	}
	actualRoutes := map[string]clientRoute{}
	for _, r := range rr {
		table, _ := strconv.Atoi(fmt.Sprint(r.Table))
		dst := r.Dst
		if dst == "default" {
			dst = "0.0.0.0/0"
		}
		if a, e := netip.ParseAddr(dst); e == nil {
			dst = a.String() + "/32"
		}
		x := clientRoute{table, dst, r.Gateway, r.Dev}
		if r.Metric != 100 {
			return nil, errors.New("unexpected VRF return route metric")
		}
		actualRoutes[x.key()] = x
	}
	out, err = e.Run(cmd("ip", "-j", "-4", "rule", "show"))
	if err != nil {
		return nil, err
	}
	var ur []struct {
		Priority     int    `json:"priority"`
		Table        any    `json:"table"`
		Source       string `json:"src"`
		SourceLength *int   `json:"srclen"`
		Ingress      string `json:"iif"`
		Protocol     any    `json:"protocol"`
		Suppress     *int   `json:"suppress_prefixlen"`
	}
	if err = json.Unmarshal([]byte(out), &ur); err != nil {
		return nil, err
	}
	actualRules := map[string]clientRule{}
	for _, r := range ur {
		table, _ := strconv.Atoi(fmt.Sprint(r.Table))
		if fmt.Sprint(r.Table) == "main" {
			table = 254
		}
		if fmt.Sprint(r.Protocol) == "244" {
			source := canonicalClientRuleSource(r.Source, r.SourceLength)
			x := clientRule{r.Priority, table, source, r.Ingress, r.Suppress != nil && *r.Suppress == 0}
			actualRules[x.key()] = x
		} else {
			for _, want := range desiredRules {
				if want.Priority == r.Priority {
					return nil, errors.New("VRF client rule priority conflicts with another owner")
				}
			}
		}
	}
	for _, p := range c.VRFClients {
		wasEnabled := false
		for _, old := range e.Current.VRFClients {
			if old.SteeringEnabled && sameWithoutItemNotes(old, p) {
				wasEnabled = true
			}
		}
		if clientSteeringActive(c, p) && !wasEnabled {
			v, _ := configuredVRF(c, p.VRF)
			out, err := e.Run(cmd("ip", "-j", "-4", "route", "show", "table", strconv.Itoa(v.Table), "exact", "0.0.0.0/0"))
			if err != nil {
				return nil, errors.New("prepare an installed default route before enabling client steering")
			}
			var defaults []struct {
				Protocol any      `json:"protocol"`
				Gateway  string   `json:"gateway"`
				Dev      string   `json:"dev"`
				Type     string   `json:"type"`
				Flags    []string `json:"flags"`
			}
			_ = json.Unmarshal([]byte(out), &defaults)
			found := false
			for _, r := range defaults {
				validDefault := (p.DefaultGateway == "" && (fmt.Sprint(r.Protocol) == "bgp" || fmt.Sprint(r.Protocol) == "186")) || (p.DefaultGateway != "" && fmt.Sprint(r.Protocol) == "244" && r.Gateway == p.DefaultGateway && r.Dev == p.DefaultInterface)
				if validDefault && (r.Type == "" || r.Type == "unicast") && !containsFlag(r.Flags, "linkdown") {
					found = true
				}
			}
			if !found {
				return nil, errors.New("prepare the selected BGP or managed static default in the VRF before enabling client steering")
			}
		}
	}

	for _, p := range c.VRFClients {
		for _, old := range e.Current.VRFClients {
			if clientSteeringActive(e.Current, old) && old.VRF == p.VRF && (old.DefaultGateway != p.DefaultGateway || old.DefaultInterface != p.DefaultInterface) {
				return nil, errors.New("disable client steering and apply before changing its default gateway")
			}
		}
	}
	var steps []Step
	// Remove old steering first, then reconcile return routes, then enable new rules.
	for _, r := range orderedClientRules(actualRules, true) {
		key := r.key()
		if _, keep := desiredRules[key]; keep {
			if _, owned := oldRules[key]; !owned {
				return nil, errors.New("VRF client rule exists outside saved configuration")
			}
			continue
		}
		if _, owned := oldRules[key]; owned {
			steps = append(steps, Step{"Remove VRF client steering rule", r.command("del"), r.command("add")})
		}
	}
	for key, r := range actualRoutes {
		if _, keep := desiredRoutes[key]; !keep {
			if _, owned := oldRoutes[key]; owned {
				steps = append(steps, Step{"Remove VRF client return " + r.Prefix, r.command("del"), r.command("add")})
			}
		}
	}
	for key, r := range desiredRoutes {
		if actual, exists := actualRoutes[key]; exists {
			if _, owned := oldRoutes[key]; !owned {
				return nil, errors.New("VRF return route exists outside saved configuration")
			}
			if actual != r {
				steps = append(steps, Step{"Update VRF client return " + r.Prefix, r.command("replace"), actual.command("replace")})
			}
		} else {
			steps = append(steps, Step{"Add VRF client return " + r.Prefix, r.command("add"), r.command("del")})
		}
	}
	for _, r := range orderedClientRules(desiredRules, false) {
		key := r.key()
		if _, exists := actualRules[key]; !exists {
			steps = append(steps, Step{"Add VRF client steering rule", r.command("add"), r.command("del")})
		}
	}
	return steps, nil
}

func orderedClientRules(input map[string]clientRule, descending bool) []clientRule {
	rows := []clientRule{}
	for _, r := range input {
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Priority == rows[j].Priority {
			return rows[i].key() < rows[j].key()
		}
		if descending {
			return rows[i].Priority > rows[j].Priority
		}
		return rows[i].Priority < rows[j].Priority
	})
	return rows
}

// iproute2 omits srclen for a host rule. Missing means the address's full
// width, not zero; explicit prefix lengths still take precedence.
func canonicalClientRuleSource(source string, length *int) string {
	if a, err := netip.ParseAddr(source); err == nil {
		bits := a.BitLen()
		if length != nil {
			bits = *length
		}
		return netip.PrefixFrom(a, bits).Masked().String()
	}
	return source
}
