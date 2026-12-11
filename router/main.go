package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed static/*
var assets embed.FS

type Address struct {
	ItemNotes

	Interface string `json:"interface"`
	CIDR      string `json:"cidr"`
	Disabled  bool   `json:"disabled,omitempty"`
}
type VLAN struct {
	ItemNotes

	VRF           string `json:"vrf,omitempty"`
	Name          string `json:"name"`
	Parent        string `json:"parent"`
	ID            int    `json:"id"`
	Label         string `json:"label,omitempty"`
	AutoInterface bool   `json:"autoInterface,omitempty"`
	Disabled      bool   `json:"disabled,omitempty"`
}
type Route struct {
	Type string `json:"type,omitempty"`
	ItemNotes

	VRF         string `json:"vrf,omitempty"`
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Interface   string `json:"interface"`
	Metric      int    `json:"metric"`
	Disabled    bool   `json:"disabled,omitempty"`
}
type NAT struct {
	ItemNotes

	Enabled         bool     `json:"enabled"`
	WAN             string   `json:"wan"`
	LAN             string   `json:"lan"`
	Subnets         []string `json:"subnets"`
	FlowOffload     bool     `json:"flowOffload"`
	FirewallManaged bool     `json:"firewallManaged"`
}
type Neighbor struct {
	ItemNotes

	Name              string          `json:"name,omitempty"`
	Instance          string          `json:"instance,omitempty"`
	ImportMode        string          `json:"importMode,omitempty"`
	UnlimitedPrefixes bool            `json:"unlimitedPrefixes,omitempty"`
	ExportRules       []BGPExportRule `json:"exportRules,omitempty"`
	UpdateSource      string          `json:"updateSource,omitempty"`
	EBGPMultihop      int             `json:"ebgpMultihop,omitempty"`
	NextHopSelf       bool            `json:"nextHopSelf,omitempty"`
	ExportPrepend     int             `json:"exportPrepend,omitempty"`
	Password          string          `json:"password,omitempty"`
	PasswordSet       bool            `json:"passwordSet,omitempty"`
	ClearPassword     bool            `json:"clearPassword,omitempty"`
	Address           string          `json:"address"`
	RemoteAS          uint32          `json:"remoteAs"`
	Import            []string        `json:"import"`
	Export            []string        `json:"export"`
	MaxPrefixes       int             `json:"maxPrefixes"`
	Disabled          bool            `json:"disabled,omitempty"`
}
type BGP struct {
	ItemNotes

	DefaultDisabled      bool          `json:"defaultDisabled,omitempty"`
	NoNetworkImportCheck bool          `json:"noNetworkImportCheck,omitempty"`
	Instances            []BGPInstance `json:"instances,omitempty"`
	Enabled              bool          `json:"enabled"`
	ASN                  uint32        `json:"asn"`
	RouterID             string        `json:"routerId"`
	Networks             []string      `json:"networks"`
	Neighbors            []Neighbor    `json:"neighbors"`
}
type Config struct {
	ManagementAddress        *Address             `json:"managementAddress,omitempty"`
	RouterDefaultRoute       *RouterDefaultRoute  `json:"routerDefaultRoute,omitempty"`
	DestinationNATRules      []DestinationNATRule `json:"destinationNATRules,omitempty"`
	PreferMainSpecificRoutes bool                 `json:"preferMainSpecificRoutes,omitempty"`
	AddressLists             []AddressList        `json:"addressLists,omitempty"`
	SourceNATOrderByPosition bool                 `json:"sourceNATOrderByPosition,omitempty"`
	SourceNATRules           []SourceNATRule      `json:"sourceNATRules,omitempty"`
	VRFs                     []VRF                `json:"vrfs,omitempty"`
	VRFClients               []VRFClientPolicy    `json:"vrfClients,omitempty"`
	QUICLearning             *QUICLearning        `json:"quicLearning,omitempty"`
	FirewallRules            []FirewallRule       `json:"firewallRules,omitempty"`
	ForwardingGuards         []ForwardingGuard    `json:"forwardingGuards,omitempty"`
	PolicyTables             []PolicyTable        `json:"policyTables,omitempty"`
	PolicyRules              []PolicyRule         `json:"policyRules,omitempty"`
	RoutingRules             []RoutingRule        `json:"routingRules,omitempty"`
	ForwardingManaged        bool                 `json:"forwardingManaged,omitempty"`
	Interfaces               []InterfaceState     `json:"interfaces,omitempty"`
	Addresses                []Address            `json:"addresses"`
	VLANs                    []VLAN               `json:"vlans"`
	Routes                   []Route              `json:"routes"`
	NAT                      NAT                  `json:"nat"`
	BGP                      BGP                  `json:"bgp"`
}
type Command struct {
	ManagementAddress *ManagementAddressOperation `json:"managementAddress,omitempty"`
	Args              []string                    `json:"args"`
	Input             string                      `json:"input,omitempty"`
	File              string                      `json:"file,omitempty"`
	Remove            bool                        `json:"remove,omitempty"`
	Sequence          []Command                   `json:"sequence,omitempty"`
	VLANMove          *VLANMoveOperation          `json:"vlanMove,omitempty"`
}
type Step struct {
	Description string  `json:"description"`
	Do          Command `json:"do"`
	Undo        Command `json:"undo"`
}
type Plan struct {
	DestinationNATNFT string   `json:"destinationNatNft,omitempty"`
	SourceNATNFT      string   `json:"sourceNatNft,omitempty"`
	GuardNFT          string   `json:"guardNft"`
	PolicyNFT         string   `json:"policyNft"`
	Steps             []Step   `json:"steps"`
	NFT               string   `json:"nft"`
	FRR               string   `json:"frr"`
	Warnings          []string `json:"warnings"`
}
type Journal struct {
	PreserveUnchangedGuards bool      `json:"preserveUnchangedGuards,omitempty"`
	Previous                Config    `json:"previous"`
	Proposed                Config    `json:"proposed"`
	Undo                    []Command `json:"undo"`
	Deadline                time.Time `json:"deadline"`
}
type Engine struct {
	restorePolicyOwner *Config
	mu                 sync.Mutex
	Dir                string
	Current            Config
	Pending            *Journal
	Run                func(Command) (string, error)
	NATCleanup         func(context.Context, Config, Config) (NATCleanupReport, error)
	LastNATCleanup     *NATCleanupReport
	ManageFRR          bool
}

var ifacePattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$`)
var protectedIPs = []string{"111.1.1.30", "111.1.1.254"}

const table = "natdeck"

func validIface(s string) bool { return ifacePattern.MatchString(s) && s != "lo" }
func ipv4(s string) bool {
	a, e := netip.ParseAddr(s)
	return e == nil && a.Is4() && !a.IsUnspecified() && !a.IsMulticast() && !a.IsLoopback()
}
func prefix(s string, host bool) bool {
	p, e := netip.ParsePrefix(s)
	return e == nil && p.Addr().Is4() && (host || p == p.Masked())
}
func validate(c Config) error {
	if err := validateManagementAddress(c); err != nil {
		return err
	}
	if err := validateRouterDefault(c); err != nil {
		return err
	}
	c = resolveAddressListMatches(c)
	if err := validateAddressLists(c); err != nil {
		return err
	}
	if err := validateItemNotes(c); err != nil {
		return err
	}
	if err := validateDestinationNAT(c); err != nil {
		return err
	}
	if err := validateSourceNAT(c); err != nil {
		return err
	}
	if err := validateVRFs(c); err != nil {
		return err
	}
	if err := validateVRFClients(c); err != nil {
		return err
	}
	if err := validateGuards(c); err != nil {
		return err
	}
	if err := validatePolicy(c); err != nil {
		return err
	}
	if err := validateInterfaceStates(c); err != nil {
		return err
	}
	if len(c.Addresses) > 64 || len(c.VLANs) > 64 || len(c.Routes) > 256 || len(c.BGP.Neighbors) > 64 {
		return errors.New("configuration exceeds item limits")
	}
	seen := map[string]bool{}
	for _, v := range c.VLANs {
		if !validVLANLabel(v.Label) {
			return errors.New("VLAN name must be a single line of at most 64 characters")
		}
		if !validIface(v.Name) || !validIface(v.Parent) || v.Name == v.Parent || v.ID < 1 || v.ID > 4094 || seen[v.Name] {
			return errors.New("invalid or duplicate VLAN")
		}
		seen[v.Name] = true
	}
	for _, v := range c.VLANs {
		if seen[v.Parent] {
			return errors.New("nested VLANs are not supported")
		}
	}
	seen = map[string]bool{}
	for _, a := range c.Addresses {
		if !validAddressInterface(a) || !prefix(a.CIDR, true) || seen[a.Interface+"/"+a.CIDR] {
			return errors.New("invalid or duplicate IPv4 address")
		}
		p, _ := netip.ParsePrefix(a.CIDR)
		if !ipv4(p.Addr().String()) {
			return errors.New("unicast address required")
		}
		for _, ip := range protectedIPs {
			if p.Addr().String() == ip {
				return errors.New("management/upstream IP addresses are protected")
			}
		}
		seen[a.Interface+"/"+a.CIDR] = true
	}
	seen = map[string]bool{}
	for _, r := range c.Routes {
		if r.Type != "" && r.Type != "blackhole" {
			return errors.New("route type must be gateway or blackhole")
		}
		if r.Type == "blackhole" && (r.Gateway != "" || r.Interface != "") {
			return errors.New("blackhole routes do not use a gateway or interface")
		}
		if !prefix(r.Destination, false) || (r.Type != "blackhole" && (!ipv4(r.Gateway) || !validIface(r.Interface))) || r.Metric < 1 || r.Metric > 65535 {
			return errors.New("route requires a canonical IPv4 prefix, unicast gateway, interface and metric 1ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“65535")
		}
		if r.Destination == "0.0.0.0/0" && r.VRF == "" {
			return errors.New("use the Router default route editor to change the main default")
		}
		p, _ := netip.ParsePrefix(r.Destination)
		for _, ip := range protectedIPs {
			a, err := netip.ParseAddr(ip)
			if r.VRF == "" && err == nil && p.Contains(a) {
				return errors.New("route would override management/upstream routing")
			}
		}
		key := fmt.Sprintf("%s/%s/%d", r.VRF, r.Destination, r.Metric)
		if seen[key] {
			return errors.New("duplicate route prefix and metric")
		}
		seen[key] = true
	}
	if c.NAT.Enabled {
		if !validIface(c.NAT.WAN) || !validIface(c.NAT.LAN) || len(c.NAT.Subnets) == 0 || len(c.NAT.Subnets) > 64 {
			return errors.New("NAT requires WAN, LAN and at least one client subnet")
		}
		for _, s := range c.NAT.Subnets {
			if !prefix(s, false) || s == "0.0.0.0/0" {
				return errors.New("NAT requires explicit canonical IPv4 client subnets")
			}
			p, _ := netip.ParsePrefix(s)
			for _, ip := range protectedIPs {
				a, err := netip.ParseAddr(ip)
				if err == nil && p.Contains(a) {
					return fmt.Errorf("NAT subnet %s includes protected management/upstream address %s; use explicit client subnets", s, ip)
				}
			}
		}
	}
	if err := validateRoutingRules(c); err != nil {
		return err
	}
	if err := validateBGP(c.BGP); err != nil {
		return err
	}
	return nil
}
func nftRules(n NAT) string {
	if !n.Enabled {
		if n.FirewallManaged {
			return "table inet natdeck {\n comment \"Managed by Natdeck\"\n chain forward { type filter hook forward priority filter; policy drop; }\n}\n"
		}
		return ""
	}
	subnets := strings.Join(n.Subnets, ", ")
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n comment \"Managed by Natdeck\"\n", table)
	if n.FlowOffload {
		fmt.Fprintf(&b, " flowtable fast { hook ingress priority 0; devices = { %q", n.WAN)
		if n.LAN != n.WAN {
			fmt.Fprintf(&b, ", %q", n.LAN)
		}
		b.WriteString(" }; }\n")
	}
	b.WriteString(" chain forward { type filter hook forward priority filter; policy drop;\n  meta nfproto ipv6 counter drop\n  ct state invalid counter drop\n")
	fmt.Fprintf(&b, "  iifname %q ip saddr != { %s } ct state new counter drop\n", n.LAN, subnets)
	for _, pair := range [][2]string{{n.LAN, n.WAN}, {n.WAN, n.LAN}} {
		if n.FlowOffload {
			fmt.Fprintf(&b, "  iifname %q oifname %q meta l4proto { tcp, udp } ct state established flow add @fast\n", pair[0], pair[1])
		}
		fmt.Fprintf(&b, "  iifname %q oifname %q ct state established,related counter accept\n", pair[0], pair[1])
		if n.WAN == n.LAN {
			break
		}
	}
	fmt.Fprintf(&b, "  iifname %q oifname %q ip saddr { %s } ct state new counter accept\n }\n", n.LAN, n.WAN, subnets)
	fmt.Fprintf(&b, " chain postrouting { type nat hook postrouting priority srcnat; policy accept;\n  oifname %q ip saddr { %s } counter masquerade\n }\n}\n", n.WAN, subnets)
	return b.String()
}
func legacyFRRRules(c BGP, forwarding ...bool) string {
	var b strings.Builder
	b.WriteString("! Managed by Natdeck\nfrr defaults traditional\nhostname natdeck\nservice integrated-vtysh-config\n")
	if len(forwarding) > 0 && forwarding[0] {
		b.WriteString("ip forwarding\n")
	} else {
		b.WriteString("no ip forwarding\n")
	}
	b.WriteString("no ipv6 forwarding\n!\n")
	if !c.Enabled {
		return b.String()
	}
	// Exact-match import/export lists. Empty lists explicitly deny all.
	for i, n := range c.Neighbors {
		if n.Disabled {
			continue
		}
		for _, p := range []struct {
			name   string
			values []string
		}{{"IN", n.Import}, {"OUT", n.Export}} {
			name := fmt.Sprintf("ND-%d-%s", i, p.name)
			if p.name == "IN" && n.ImportMode == "all" {
				fmt.Fprintf(&b, "ip prefix-list %s seq 1 permit 0.0.0.0/0 le 32\n", name)
			}
			for j, s := range p.values {
				fmt.Fprintf(&b, "ip prefix-list %s seq %d permit %s\n", name, (j+1)*10, s)
			}
			fmt.Fprintf(&b, "ip prefix-list %s seq %d deny 0.0.0.0/0 le 32\n", name, (len(p.values)+1)*10)
		}
	}
	for i, n := range c.Neighbors {
		if !n.Disabled {
			renderExportPolicy(&b, c.ASN, i, n)
		}
	}
	fmt.Fprintf(&b, "router bgp %d\n bgp router-id %s\n bgp ebgp-requires-policy\n no bgp default ipv4-unicast\n", c.ASN, c.RouterID)
	if c.NoNetworkImportCheck {
		b.WriteString(" no bgp network import-check\n")
	}
	for _, n := range c.Neighbors {
		if n.Disabled {
			continue
		}
		fmt.Fprintf(&b, " neighbor %s remote-as %d\n", n.Address, n.RemoteAS)
		advancedFRRNeighbor(&b, n)
	}
	b.WriteString(" address-family ipv4 unicast\n")
	for _, s := range c.Networks {
		fmt.Fprintf(&b, "  network %s\n", s)
	}
	for i, n := range c.Neighbors {
		if n.Disabled {
			continue
		}
		fmt.Fprintf(&b, "  neighbor %s activate\n  neighbor %s prefix-list ND-%d-IN in\n  neighbor %s prefix-list ND-%d-OUT out\n", n.Address, n.Address, i, n.Address, i)
		if !n.UnlimitedPrefixes {
			fmt.Fprintf(&b, "  neighbor %s maximum-prefix %d\n", n.Address, n.MaxPrefixes)
		}
		if len(n.ExportRules) > 0 {
			fmt.Fprintf(&b, "  neighbor %s send-community standard\n", n.Address)
		}
		if n.NextHopSelf {
			fmt.Fprintf(&b, "  neighbor %s next-hop-self\n", n.Address)
		}
		if n.ExportPrepend > 0 || len(n.ExportRules) > 0 {
			fmt.Fprintf(&b, "  neighbor %s route-map ND-%d-EXPORT out\n", n.Address, i)
		}
	}
	b.WriteString(" exit-address-family\nexit\n!\n")
	return b.String()
}
func cmd(args ...string) Command { return Command{Args: args} }
func execute(c Command) (string, error) {
	if c.ManagementAddress != nil {
		return executeManagementAddress(*c.ManagementAddress, execute)
	}
	if c.VLANMove != nil {
		return "", executeVLANMove(*c.VLANMove, execute)
	}
	if len(c.Sequence) > 0 {
		for _, step := range c.Sequence {
			if _, err := execute(step); err != nil {
				return "", err
			}
		}
		return "", nil
	}
	if c.File != "" {
		if c.File != "/etc/frr/frr.conf" {
			return "", errors.New("unapproved file target")
		}
		if c.Remove {
			return "", os.Remove(c.File)
		}
		return "", atomicWrite(c.File, []byte(c.Input), 0640)
	}
	if len(c.Args) == 0 {
		return "", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p := exec.CommandContext(ctx, c.Args[0], c.Args[1:]...)
	p.Stdin = strings.NewReader(c.Input)
	out, e := p.CombinedOutput()
	if e != nil {
		if frrCommand(c) {
			return "", fmt.Errorf("%s failed: %w; inspect FRR locally for details", c.Args[0], e)
		}
		return string(out), fmt.Errorf("%s: %w: %s", c.Args[0], e, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
func atomicWrite(path string, b []byte, mode os.FileMode) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".natdeck-*")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if path == "/etc/frr/frr.conf" {
		u, err := user.Lookup("frr")
		if err != nil {
			f.Close()
			return err
		}
		uid, err := strconv.Atoi(u.Uid)
		if err != nil {
			f.Close()
			return err
		}
		gid, err := strconv.Atoi(u.Gid)
		if err != nil {
			f.Close()
			return err
		}
		if err = f.Chown(uid, gid); err != nil {
			f.Close()
			return err
		}
	}
	if e = f.Chmod(mode); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(name, path); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e == nil {
		defer d.Close()
		_ = d.Sync()
	}
	return nil
}
func (e *Engine) save(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(e.Dir, name), b, 0600)
}
func same(a, b any) bool { x, _ := json.Marshal(a); y, _ := json.Marshal(b); return bytes.Equal(x, y) }
func has[T any](list []T, v T) bool {
	for _, a := range list {
		if sameWithoutItemNotes(a, v) {
			return true
		}
	}
	return false
}
func routeKey(r Route) string { return fmt.Sprintf("%s/%s/%d", r.VRF, r.Destination, r.Metric) }
func routeCommand(verb string, r Route) Command {
	if r.Type == "blackhole" {
		args := []string{"ip", "route", verb, "blackhole", r.Destination}
		if r.VRF != "" {
			args = append(args, "vrf", r.VRF)
		}
		args = append(args, "metric", strconv.Itoa(r.Metric), "proto", "242")
		return cmd(args...)
	}
	args := []string{"ip", "route", verb}
	if r.VRF != "" {
		args = append(args, "vrf", r.VRF)
	}
	args = append(args, r.Destination, "via", r.Gateway, "dev", r.Interface, "metric", strconv.Itoa(r.Metric), "proto", "242")
	return cmd(args...)
}
func (e *Engine) normalize(c Config) Config {
	c = resolveAddressListMatches(c)
	c = sourceNATPositionConfig(c)
	c.ForwardingManaged = c.ForwardingManaged || len(destinationNATTargets(c)) > 0 || e.Current.ForwardingManaged || len(activePolicy(c)) > 0 || len(c.VRFClients) > 0 || len(c.RoutingRules) > 0
	c.NAT.FirewallManaged = c.NAT.FirewallManaged || c.NAT.Enabled || e.Current.NAT.FirewallManaged || e.Current.NAT.Enabled
	if c.VLANs != nil {
		c.VLANs = append([]VLAN{}, c.VLANs...)
	}
	for i := range c.VLANs {
		v := &c.VLANs[i]
		v.Label = strings.TrimSpace(v.Label)
		// Existing interface names are durable keys for addresses, routing and QoS.
		for _, old := range e.Current.VLANs {
			if v.Name == old.Name && (v.ID != old.ID || v.Parent != old.Parent) {
				v.AutoInterface = false
				break
			}
		}
		if v.AutoInterface || strings.TrimSpace(v.Name) == "" {
			v.Name = autoVLANName(v.Parent, v.ID)
		}
	}
	return c
}

// plan owns only objects recorded in Current. It refuses to take over existing
// unmanaged addresses, VLANs, routes or FRR configuration.
func (e *Engine) planResolved(c Config) (Plan, error) {
	c = e.normalize(c)
	if err := validate(c); err != nil {
		return Plan{}, err
	}
	if !sameAddress(managementAddress(c), managementAddress(e.Current)) && !same(c.VLANs, e.Current.VLANs) {
		return Plan{}, errors.New("apply VLAN changes separately from a management-address change")
	}
	if plan, handled, err := e.vlanParentMovePlan(c); handled {
		return plan, err
	}
	if err := e.validateBGPContexts(c.BGP, c.VRFs); err != nil {
		return Plan{}, err
	}
	p := Plan{GuardNFT: guardNFT(c), PolicyNFT: policyNFT(c), NFT: configuredNFT(c), FRR: frrRules(c.BGP, forwardingWanted(c)), Warnings: []string{"Managed settings are additional to the existing OS configuration. Management IP remains protected. Router default changes use the rollback window.", "Apply starts a 120-second rollback window. Keep changes only after testing connectivity."}}
	for name, reason := range inactiveReturnPolicies(c) {
		p.Warnings = append(p.Warnings, "Inactive rule "+name+": "+reason+". Saved enable state is preserved; restoring its return path resumes routing and NAT.")
	}
	add := func(s string, d, u Command) { p.Steps = append(p.Steps, Step{s, d, u}) }
	guardBefore, guardAfter, guardErr := e.guardSteps(c)
	if guardErr != nil {
		return p, guardErr
	}
	p.Steps = append(p.Steps, guardBefore...)
	if p.GuardNFT != "" {
		p.Warnings = append(p.Warnings, "Forwarding guards drop matching traffic on any other outgoing interface, including established flows. Save and keep guards separately before cutover so later rollback retains them. Guards do not enable forwarding; external bypass forwarding must remain off.")
	}
	vrfBefore, vrfAfter, err := e.vrfSteps(c)
	if err != nil {
		return p, err
	}
	p.Steps = append(p.Steps, vrfBefore...)
	interfaceUp, interfaceDown, err := e.interfaceSteps(c)
	if err != nil {
		return p, err
	}
	p.Steps = append(p.Steps, interfaceUp...)
	var vlanDown []Step
	for _, v := range c.VLANs {
		oldVLAN, owned := findVLAN(e.Current.VLANs, v)
		if !owned {
			if _, err := e.Run(cmd("ip", "link", "show", "dev", v.Name)); err == nil {
				return p, fmt.Errorf("VLAN %s already exists or has changed; remove its managed configuration first", v.Name)
			}
			add("Create VLAN "+v.Name, cmd("ip", "link", "add", "link", v.Parent, "name", v.Name, "type", "vlan", "id", strconv.Itoa(v.ID)), cmd("ip", "link", "delete", "dev", v.Name))
			if !v.Disabled {
				add("Bring up "+v.Name, cmd("ip", "link", "set", "dev", v.Name, "up"), cmd("ip", "link", "set", "dev", v.Name, "down"))
			}
		}
		if owned && v.Disabled != oldVLAN.Disabled {
			out, err := e.Run(cmd("ip", "-j", "link", "show", "dev", v.Name))
			if err != nil {
				return p, err
			}
			var links []struct {
				Flags []string `json:"flags"`
			}
			if err = json.Unmarshal([]byte(out), &links); err != nil || len(links) != 1 {
				return p, errors.New("cannot read current VLAN link state")
			}
			previous := "down"
			for _, flag := range links[0].Flags {
				if flag == "UP" {
					previous = "up"
				}
			}
			next := "up"
			if v.Disabled {
				next = "down"
				p.Warnings = append(p.Warnings, "Disabling VLAN "+v.Name+" suspends dependent routes, policies and client steering while retaining saved settings. Re-enabling resumes dependencies whose own switches are enabled.")
			}
			step := Step{"Set VLAN " + v.Name + " " + next, cmd("ip", "link", "set", "dev", v.Name, next), cmd("ip", "link", "set", "dev", v.Name, previous)}
			if v.Disabled {
				vlanDown = append(vlanDown, step)
			} else {
				p.Steps = append(p.Steps, step)
			}
		}
		if v.Label != oldVLAN.Label {
			oldAlias := ""
			if owned {
				out, err := e.Run(cmd("ip", "-j", "-d", "link", "show", "dev", v.Name))
				if err != nil {
					return p, err
				}
				var links []struct {
					Alias string `json:"ifalias"`
				}
				if err = json.Unmarshal([]byte(out), &links); err != nil || len(links) != 1 {
					return p, errors.New("cannot read current VLAN name")
				}
				oldAlias = links[0].Alias
			}
			add("Set VLAN name on "+v.Name, cmd("ip", "link", "set", "dev", v.Name, "alias", v.Label), cmd("ip", "link", "set", "dev", v.Name, "alias", oldAlias))
		}
	}
	for _, v := range c.VLANs {
		old, owned := findVLAN(e.Current.VLANs, v)
		step, err := e.vlanVRFStep(v, old, owned, c)
		if err != nil {
			return p, err
		}
		if step != nil {
			p.Steps = append(p.Steps, *step)
		}
	}
	for _, a := range c.Addresses {
		if a.Disabled || has(e.Current.Addresses, a) {
			continue
		}
		out, _ := e.Run(cmd("ip", "-j", "-4", "addr", "show", "dev", a.Interface))
		var links []struct {
			Info []struct {
				Local  string `json:"local"`
				Prefix int    `json:"prefixlen"`
			} `json:"addr_info"`
		}
		if json.Unmarshal([]byte(out), &links) == nil {
			for _, l := range links {
				for _, x := range l.Info {
					if fmt.Sprintf("%s/%d", x.Local, x.Prefix) == a.CIDR {
						return p, fmt.Errorf("address %s already exists outside Natdeck", a.CIDR)
					}
				}
			}
		}
		add("Add IP "+a.CIDR+" on "+a.Interface, cmd("ip", "addr", "add", a.CIDR, "dev", a.Interface), cmd("ip", "addr", "del", a.CIDR, "dev", a.Interface))
	}
	for _, r := range c.Routes {
		if r.Disabled || !interfaceAvailable(c, r.Interface) || (has(e.Current.Routes, r) && interfaceAvailable(e.Current, r.Interface)) {
			continue
		}
		replaced := false
		for _, old := range e.Current.Routes {
			if !old.Disabled && interfaceAvailable(e.Current, old.Interface) && routeKey(old) == routeKey(r) {
				add("Update managed route "+r.Destination, routeCommand("replace", r), routeCommand("replace", old))
				replaced = true
				break
			}
		}
		if !replaced {
			add("Add route "+r.Destination, routeCommand("add", r), routeCommand("del", r))
		}
	}
	if err := e.protectProviderDefaults(c); err != nil {
		return p, err
	}
	clientSteps, err := e.vrfClientSteps(c)
	if err != nil {
		return p, err
	}
	p.Steps = append(p.Steps, clientSteps...)
	dnatSteps, dnatErr := e.destinationNATSteps(c)
	if dnatErr != nil {
		return p, dnatErr
	}
	p.Steps = append(p.Steps, dnatSteps...)
	p.DestinationNATNFT = destinationNATNFT(c)
	if len(c.DestinationNATRules) > 0 {
		p.Warnings = append(p.Warnings, "Destination NAT applies to new IPv4 connections. First matching rule wins. Replies are pinned to the selected or incoming-interface routing context. Firewall rules and forwarding guards still apply. Targets need a valid return path through Ubuntu; same-LAN hairpin traffic may also need Source NAT. Existing connections retain their old translations until they reconnect.")
	}
	snatSteps, snatErr := e.sourceNATSteps(c, false)
	if snatErr != nil {
		return p, snatErr
	}
	p.SourceNATNFT = sourceNATNFT(c)
	p.Steps = append(p.Steps, snatSteps...)
	if len(c.SourceNATRules) > 0 {
		p.Warnings = append(p.Warnings, "Source NAT applies to new IPv4 connections on selected egress interfaces. After Keep changes, affected managed connections are automatically reset to use the new NAT decision; sessions may reconnect briefly. Ambiguous interface ownership is skipped and cleanup errors are shown in Source NAT. Client routing and public-IP return routing must be configured separately.")
	}
	if !sameWithoutItemNotes(c.NAT, e.Current.NAT) || configuredNFT(c) != configuredNFT(e.Current) {
		old, err := e.Run(cmd("nft", "list", "table", "inet", table))
		exists := err == nil
		if exists && !strings.Contains(old, "Managed by Natdeck") {
			return p, errors.New("nftables table natdeck exists outside this application; refusing to replace it")
		}
		if !exists {
			if _, err = e.Run(cmd("nft", "list", "tables")); err != nil {
				return p, err
			}
		}
		batch := p.NFT
		if exists {
			batch = "delete table inet " + table + "\n" + batch
		}
		if batch != "" {
			if _, err = e.Run(Command{Args: []string{"nft", "--check", "-f", "-"}, Input: batch}); err != nil {
				return p, fmt.Errorf("nftables validation: %w", err)
			}
			undo := ""
			if p.NFT != "" {
				undo = "delete table inet " + table + "\n"
			}
			if exists {
				undo += old
			}
			add("Replace Natdeck firewall and NAT table", Command{Args: []string{"nft", "-f", "-"}, Input: batch}, Command{Args: []string{"nft", "-f", "-"}, Input: undo})
		}
	}
	forwardSteps, err := e.forwardingSteps(c)
	if err != nil {
		return p, err
	}
	p.Steps = append(p.Steps, forwardSteps...)
	if len(forwardSteps) > 0 {
		p.Warnings = append(p.Warnings, "Enabling IPv4 forwarding resets kernel parameters to router defaults. Policy interfaces use loose reverse-path validation and disable ICMP redirects; recorded values are restored on rollback.")
	}
	specificSteps, err := e.specificRouteSteps(c)
	if err != nil {
		return p, err
	}
	p.Steps = append(p.Steps, specificSteps...)
	if c.PreferMainSpecificRoutes {
		p.Warnings = append(p.Warnings, "More-specific main-table routes, including BGP, static and connected routes, take precedence over native provider and policy routing. Main-table defaults do not override the selected provider.")
	}
	policyBefore, policyAfter, err := e.policySteps(c)
	if err != nil {
		return p, err
	}
	p.Steps = append(p.Steps, policyBefore...)
	nativeBefore, nativeAfter, nativeErr := e.nativeRoutingSteps(c)
	if nativeErr != nil {
		return p, nativeErr
	}
	p.Steps = append(p.Steps, nativeBefore...)
	if len(activePolicy(c)) > 0 {
		p.Warnings = append(p.Warnings, "Policy routing applies to matching ingress/client traffic; local management destinations and router-originated traffic keep normal routing. Earlier priorities match first. Disabling a rule falls back to later rules or the main table. Existing firewall and NAT settings still apply.")
	}

	if e.frrNeedsReload(c) {
		if _, err := e.Run(cmd("vtysh", "-c", "show version")); err != nil {
			return p, errors.New("BGP requires FRR installation and a running bgpd; no packages are installed by the dashboard")
		}
		old, err := os.ReadFile("/etc/frr/frr.conf")
		if err != nil {
			return p, err
		}
		if !bytes.Contains(old, []byte("! Managed by Natdeck")) {
			return p, errors.New("FRR config is not owned by Natdeck; back up and explicitly migrate it before BGP control")
		}
		// Validate the integrated configuration, including zebra forwarding commands,
		// without sending any commands to the running daemons.
		f, err := os.CreateTemp("/etc/frr", ".natdeck-check-*.conf")
		if err != nil {
			return p, err
		}
		name := f.Name()
		defer os.Remove(name)
		if err = f.Chmod(0600); err == nil {
			_, err = f.WriteString(p.FRR)
		}
		_ = f.Close()
		if err != nil {
			return p, err
		}
		if _, err = e.Run(cmd("vtysh", "-C", "-f", name)); err != nil {
			return p, err
		}
		// Register old-file restoration before reload so rollback restores the file,
		// then reloads it in reverse order.
		add("Register FRR rollback", Command{}, cmd("systemctl", "reload", "frr"))
		add("Write FRR configuration", Command{File: "/etc/frr/frr.conf", Input: p.FRR}, Command{File: "/etc/frr/frr.conf", Input: string(old)})
		add("Reload FRR", cmd("systemctl", "reload", "frr"), Command{})
	}
	for _, r := range e.Current.Routes {
		if r.Disabled || !interfaceAvailable(e.Current, r.Interface) {
			continue
		}
		retained := false
		for _, next := range c.Routes {
			if !next.Disabled && interfaceAvailable(c, next.Interface) && routeKey(next) == routeKey(r) {
				retained = true
				break
			}
		}
		if !retained {
			add("Remove managed route "+r.Destination, routeCommand("del", r), routeCommand("add", r))
		}
	}
	p.Steps = append(p.Steps, nativeAfter...)
	p.Steps = append(p.Steps, policyAfter...)
	for _, a := range e.Current.Addresses {
		if !a.Disabled && !has(c.Addresses, a) {
			if err := e.checkAddressRemoval(a, c); err != nil {
				return p, err
			}
			add("Remove managed IP "+a.CIDR, cmd("ip", "addr", "del", a.CIDR, "dev", a.Interface), cmd("ip", "addr", "add", a.CIDR, "dev", a.Interface))
		}
	}
	for _, v := range e.Current.VLANs {
		if _, retained := findVLAN(c.VLANs, v); retained {
			continue
		}
		for _, t := range c.PolicyTables {
			if t.Interface == v.Name {
				return p, errors.New("remove policy tables before deleting their VLAN")
			}
		}
		for _, r := range allPolicyRules(c) {
			if r.Ingress == v.Name {
				return p, errors.New("remove policy rules before deleting their ingress VLAN")
			}
		}
		for _, a := range c.Addresses {
			if a.Interface == v.Name {
				return p, errors.New("remove managed addresses before deleting their VLAN")
			}
		}
		for _, r := range c.Routes {
			if r.Interface == v.Name {
				return p, errors.New("remove managed routes before deleting their VLAN")
			}
		}
		if c.NAT.Enabled && (c.NAT.WAN == v.Name || c.NAT.LAN == v.Name) {
			return p, errors.New("change NAT interfaces before deleting their VLAN")
		}
		out, err := e.Run(cmd("ip", "-j", "-4", "addr", "show", "dev", v.Name))
		if err != nil {
			return p, err
		}
		var links []struct {
			Info []struct {
				Local  string `json:"local"`
				Prefix int    `json:"prefixlen"`
			} `json:"addr_info"`
		}
		if err = json.Unmarshal([]byte(out), &links); err != nil {
			return p, err
		}
		for _, link := range links {
			for _, a := range link.Info {
				if !has(e.Current.Addresses, Address{Interface: v.Name, CIDR: fmt.Sprintf("%s/%d", a.Local, a.Prefix)}) {
					return p, errors.New("VLAN has an unmanaged address; use console maintenance")
				}
			}
		}
		out, err = e.Run(cmd("ip", "-j", "-4", "route", "show", "dev", v.Name))
		if err != nil {
			return p, err
		}
		var routes []struct {
			Dst      string `json:"dst"`
			Gateway  string `json:"gateway"`
			Metric   int    `json:"metric"`
			Protocol any    `json:"protocol"`
		}
		if err = json.Unmarshal([]byte(out), &routes); err != nil {
			return p, err
		}
		for _, r := range routes {
			if r.Protocol == "kernel" {
				continue
			}
			found := false
			for _, old := range e.Current.Routes {
				if !old.Disabled && old.Interface == v.Name && old.Destination == r.Dst && old.Gateway == r.Gateway && old.Metric == r.Metric {
					found = true
				}
			}
			if !found {
				return p, errors.New("VLAN has an unmanaged route; use console maintenance")
			}
		}
		undo := Command{Sequence: []Command{cmd("ip", "link", "add", "link", v.Parent, "name", v.Name, "type", "vlan", "id", strconv.Itoa(v.ID))}}
		if v.VRF != "" {
			undo.Sequence = append(undo.Sequence, cmd("ip", "link", "set", "dev", v.Name, "master", v.VRF))
		}
		if !v.Disabled {
			undo.Sequence = append(undo.Sequence, cmd("ip", "link", "set", "dev", v.Name, "up"))
		}
		if v.Label != "" {
			undo.Sequence = append(undo.Sequence, cmd("ip", "link", "set", "dev", v.Name, "alias", v.Label))
		}
		add("Remove managed VLAN "+v.Name, cmd("ip", "link", "delete", "dev", v.Name), undo)
	}
	if c.NAT.Enabled && c.NAT.WAN == c.NAT.LAN {
		p.Warnings = append(p.Warnings, "Shared untagged WAN/LAN provides no layer-2 isolation. Clients can bypass this router. The shared 10 Gbps link limits aggregate routed traffic.")
	}
	if c.NAT.FlowOffload {
		p.Warnings = append(p.Warnings, "Flow offload bypasses later forwarding hooks and counters. Leave off when using per-packet accounting, policy routing, shaping or other firewall managers.")
	}
	p.Steps = append(p.Steps, vlanDown...)
	p.Steps = append(p.Steps, interfaceDown...)
	if len(interfaceDown) > 0 {
		p.Warnings = append(p.Warnings, "Disabling a network interface interrupts traffic on it and its dependent VLANs. Saved addresses and routes remain configured. Keep changes only after testing connectivity.")
	}
	managementSteps, managementErr := e.managementAddressSteps(c)
	if managementErr != nil {
		return p, managementErr
	}
	managementAfter := []Step{}
	for _, step := range managementSteps {
		if strings.HasPrefix(step.Description, "Protect secondary") || strings.HasPrefix(step.Description, "Add replacement") {
			p.Steps = append(p.Steps, step)
		} else {
			managementAfter = append(managementAfter, step)
		}
	}
	defaultSteps, defaultErr := e.routerDefaultSteps(c)
	if defaultErr != nil {
		return p, defaultErr
	}
	p.Steps = append(p.Steps, defaultSteps...)
	if len(defaultSteps) > 0 {
		p.Warnings = append(p.Warnings, "The router main default changes. Test connectivity and Keep changes within the 120-second rollback window. The committed choice is restored after boot.")
	}
	p.Steps = append(p.Steps, managementAfter...)
	if len(managementSteps) > 0 {
		p.Warnings = append(p.Warnings, "Management address changes: reconnect to the new HTTPS address, log in, and Keep changes within 120 seconds. Otherwise the previous address is restored. Existing TLS certificate may need acceptance for the new IP. The OS address is overridden after network-online on boot.")
	}
	p.Steps = append(p.Steps, guardAfter...)
	p.Steps = append(p.Steps, vrfAfter...)
	return p, nil
}
func (e *Engine) rollbackLocked() (returnErr error) {
	previous, proposed := Config{}, Config{}
	if e.Pending != nil {
		previous, proposed = e.Pending.Previous, e.Pending.Proposed
	}
	defer func() { returnErr = e.protectedError(returnErr, previous, proposed) }()
	if e.Pending == nil {
		return nil
	}
	j := e.Pending
	preserveGuards := false
	if j.PreserveUnchangedGuards && guardNFT(j.Previous) == guardNFT(j.Proposed) {
		exists, err := e.guardTableExists()
		preserveGuards = err == nil && exists
	}
	if !preserveGuards {
		if err := e.restoreGuards(j.Previous, j.Proposed); err != nil {
			return fmt.Errorf("restore forwarding protection before rollback: %w", err)
		}
	}
	for len(j.Undo) > 0 {
		i := len(j.Undo) - 1
		if _, err := e.Run(j.Undo[i]); err != nil {
			return fmt.Errorf("rollback paused at step %d: %w", i, err)
		}
		j.Undo = j.Undo[:i]
		if err := e.save("pending.json", j); err != nil {
			return err
		}
	}
	// Undo may be retried after reboot; finish with the committed restrictions.
	if !preserveGuards && len(j.Previous.ForwardingGuards)+len(j.Proposed.ForwardingGuards) > 0 {
		final := j.Previous
		if len(final.ForwardingGuards) == 0 {
			final.ForwardingGuards = append([]ForwardingGuard{}, j.Proposed.ForwardingGuards...)
			for i := range final.ForwardingGuards {
				final.ForwardingGuards[i].Disabled = true
			}
		}
		if err := e.restoreGuards(final); err != nil {
			return err
		}
	}
	if err := e.save("config.json", j.Previous); err != nil {
		return err
	}
	e.Current = j.Previous
	if err := os.Remove(filepath.Join(e.Dir, "pending.json")); err != nil && !os.IsNotExist(err) {
		return err
	}
	e.Pending = nil
	return nil
}
func (e *Engine) apply(c Config, revisions ...string) (result Plan, returnErr error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(revisions) > 0 && revisions[0] != "" && strings.Trim(revisions[0], "\"") != configurationDiskRevision(e.Dir) {
		return Plan{}, errConfigurationRevision
	}
	original := c
	defer func() { returnErr = e.protectedError(returnErr, original, c) }()
	if e.Pending != nil {
		return Plan{}, errors.New("another change is awaiting keep/rollback")
	}
	resolved, err := resolveBGPSecrets(c, e.Current)
	if err != nil {
		return Plan{}, err
	}
	c = e.normalize(resolved)
	p, err := e.planResolved(c)
	if err != nil {
		return p, err
	}
	return e.applyPlanLocked(p, c, e.Current)
}
func (e *Engine) applyPlanLocked(p Plan, c Config, previous Config) (Plan, error) {
	return e.applyPlanGuardModeLocked(p, c, previous, false)
}
func (e *Engine) applyPlanGuardModeLocked(p Plan, c Config, previous Config, preserveGuards bool) (Plan, error) {
	if preserveGuards && guardNFT(c) != guardNFT(previous) {
		return p, errors.New("cannot preserve forwarding guards while changing their configuration")
	}
	j := &Journal{Previous: previous, Proposed: c, Deadline: time.Now().Add(120 * time.Second), PreserveUnchangedGuards: preserveGuards}
	e.Pending = j
	var err error
	if err = e.save("pending.json", j); err != nil {
		e.Pending = nil
		return p, err
	}
	for _, s := range p.Steps {
		// A VLAN recreation can lose its link between commands. Persist its
		// recoverable snapshot before the first destructive operation.
		preJournal := s.Do.VLANMove != nil || s.Do.ManagementAddress != nil
		if preJournal {
			j.Undo = append(j.Undo, s.Undo)
			if err = e.save("pending.json", j); err != nil {
				j.Undo = j.Undo[:len(j.Undo)-1]
				re := e.rollbackLocked()
				return p, fmt.Errorf("migration journal write: %v; rollback: %v", err, re)
			}
		}
		// Ordinary commands that fail must not add an undo for an unapplied change.
		// A crash between execution and journal update requires console reconciliation.
		if _, err = e.Run(s.Do); err != nil {
			re := e.rollbackLocked()
			return p, fmt.Errorf("%s: %v; rollback: %v", s.Description, err, re)
		}
		if !preJournal {
			j.Undo = append(j.Undo, s.Undo)
		}
		if err = e.save("pending.json", j); err != nil {
			re := e.rollbackLocked()
			return p, fmt.Errorf("journal write: %v; rollback: %v", err, re)
		}
	}
	return p, nil
}
func (e *Engine) restoreManaged() error {
	desired := e.Current
	e.restorePolicyOwner = &desired
	defer func() { e.restorePolicyOwner = nil }()
	if err := e.restoreGuards(desired); err != nil {
		return err
	}
	actual := Config{ManagementAddress: desired.ManagementAddress, PolicyTables: desired.PolicyTables, ForwardingGuards: desired.ForwardingGuards}
	actual.VRFClients = desired.VRFClients
	if len(desired.Interfaces) > 0 {
		links, err := e.readVRFLinks()
		if err != nil {
			return err
		}
		for _, item := range desired.Interfaces {
			if item.VRF != "" {
				for _, l := range links {
					if l.Name == item.Name {
						if l.Master != "" && l.Master != item.VRF {
							return fmt.Errorf("managed Ethernet %s belongs to another routing context", item.Name)
						}
						item.VRF = l.Master
						actual.Interfaces = append(actual.Interfaces, item)
					}
				}
			}
		}
	}
	if err := e.restoreVRFInventory(desired, &actual); err != nil {
		return err
	}
	// On boot, retain only managed objects that still exist. Recreate missing ones
	// without adopting objects outside the committed configuration.
	for _, v := range desired.VLANs {
		out, err := e.Run(cmd("ip", "-j", "-d", "link", "show", "dev", v.Name))
		if err != nil {
			continue
		}
		var links []struct {
			Link  string   `json:"link"`
			Alias string   `json:"ifalias"`
			Flags []string `json:"flags"`
			Info  struct {
				Kind string `json:"info_kind"`
				Data struct {
					ID int `json:"id"`
				} `json:"info_data"`
			} `json:"linkinfo"`
		}
		if json.Unmarshal([]byte(out), &links) != nil || len(links) != 1 || links[0].Info.Kind != "vlan" || links[0].Info.Data.ID != v.ID || links[0].Link != v.Parent {
			return fmt.Errorf("managed VLAN %s no longer matches; console reconciliation required", v.Name)
		}
		var masters []struct {
			Master string `json:"master"`
		}
		_ = json.Unmarshal([]byte(out), &masters)
		actualVLAN := v
		if len(masters) > 0 {
			actualVLAN.VRF = masters[0].Master
		}
		actualVLAN.Label = links[0].Alias
		actualVLAN.Disabled = true
		for _, flag := range links[0].Flags {
			if flag == "UP" {
				actualVLAN.Disabled = false
			}
		}
		actual.VLANs = append(actual.VLANs, actualVLAN)
	}
	for _, a := range desired.Addresses {
		if a.Disabled {
			continue
		}
		out, err := e.Run(cmd("ip", "-j", "-4", "addr", "show", "dev", a.Interface))
		if err != nil {
			continue
		}
		var links []struct {
			Info []struct {
				Local  string `json:"local"`
				Prefix int    `json:"prefixlen"`
			} `json:"addr_info"`
		}
		if err = json.Unmarshal([]byte(out), &links); err != nil {
			return err
		}
		for _, l := range links {
			for _, x := range l.Info {
				if fmt.Sprintf("%s/%d", x.Local, x.Prefix) == a.CIDR {
					actual.Addresses = append(actual.Addresses, a)
				}
			}
		}
	}
	for _, r := range desired.Routes {
		if r.Disabled {
			continue
		}
		args := []string{"ip", "-j", "-4", "route", "show"}
		if r.VRF != "" {
			args = append(args, "vrf", r.VRF)
		}
		args = append(args, "exact", r.Destination)
		out, err := e.Run(cmd(args...))
		if err != nil {
			if r.VRF != "" {
				continue
			}
			return err
		}
		var routes []struct {
			Type      string `json:"type"`
			Gateway   string `json:"gateway"`
			Interface string `json:"dev"`
			Metric    int    `json:"metric"`
			Protocol  any    `json:"protocol"`
		}
		if err = json.Unmarshal([]byte(out), &routes); err != nil {
			return err
		}
		for _, x := range routes {
			if (x.Type == r.Type || x.Type == "unicast" && r.Type == "") && x.Interface == r.Interface && x.Gateway == r.Gateway && x.Metric == r.Metric {
				if fmt.Sprint(x.Protocol) != "242" {
					return errors.New("managed route conflicts with another route owner")
				}
				actual.Routes = append(actual.Routes, r)
			}
		}
	}
	e.Current = actual
	p, err := e.plan(desired)
	if err != nil {
		e.Current = desired
		return err
	}
	if _, err = e.applyPlanLocked(p, desired, desired); err != nil {
		return err
	}
	if err = e.save("config.json", desired); err != nil {
		return err
	}
	if err = os.Remove(filepath.Join(e.Dir, "pending.json")); err != nil {
		return err
	}
	e.Current = desired
	e.Pending = nil
	return nil
}

type CPU struct{ Total, Idle uint64 }
type InterfaceMetric struct {
	Physical bool    `json:"physical"`
	Index    int     `json:"index"`
	Name     string  `json:"name"`
	RxBytes  uint64  `json:"rxBytes"`
	TxBytes  uint64  `json:"txBytes"`
	RxMbps   float64 `json:"rxMbps"`
	TxMbps   float64 `json:"txMbps"`
	Speed    int     `json:"speed"`
	State    string  `json:"state"`
}
type Metrics struct {
	ConntrackHealth *conntrackHealthSummary `json:"conntrackHealth,omitempty"`
	At              time.Time               `json:"at"`
	CPU             float64                 `json:"cpu"`
	MemoryUsed      uint64                  `json:"memoryUsed"`
	MemoryTotal     uint64                  `json:"memoryTotal"`
	Uptime          float64                 `json:"uptime"`
	Conntrack       string                  `json:"conntrack"`
	ConntrackMax    string                  `json:"conntrackMax"`
	Interfaces      []InterfaceMetric       `json:"interfaces"`
	BGP             json.RawMessage         `json:"bgp,omitempty"`
	BGPError        string                  `json:"bgpError,omitempty"`
	Resources       ResourceMetrics         `json:"resources"`
}

func read(path string) string   { b, _ := os.ReadFile(path); return strings.TrimSpace(string(b)) }
func number(path string) uint64 { n, _ := strconv.ParseUint(read(path), 10, 64); return n }
func cpu() CPU {
	f := strings.Fields(strings.Split(read("/proc/stat"), "\n")[0])
	var c CPU
	for i, s := range f[1:] {
		if i >= 8 {
			break
		}
		n, _ := strconv.ParseUint(s, 10, 64)
		c.Total += n
		if i == 3 || i == 4 {
			c.Idle += n
		}
	}
	return c
}
func collect(previous Metrics, pc CPU) (Metrics, CPU) {
	m := Metrics{At: time.Now(), Conntrack: read("/proc/sys/net/netfilter/nf_conntrack_count"), ConntrackMax: read("/proc/sys/net/netfilter/nf_conntrack_max"), Interfaces: []InterfaceMetric{}}
	cc := cpu()
	if pc.Total > 0 && cc.Total > pc.Total {
		m.CPU = 100 * (1 - float64(cc.Idle-pc.Idle)/float64(cc.Total-pc.Total))
	}
	for _, l := range strings.Split(read("/proc/meminfo"), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		n, _ := strconv.ParseUint(f[1], 10, 64)
		if f[0] == "MemTotal:" {
			m.MemoryTotal = n * 1024
		}
		if f[0] == "MemAvailable:" {
			m.MemoryUsed = n * 1024
		}
	}
	if m.MemoryTotal >= m.MemoryUsed {
		m.MemoryUsed = m.MemoryTotal - m.MemoryUsed
	}
	up := strings.Fields(read("/proc/uptime"))
	if len(up) > 0 {
		m.Uptime, _ = strconv.ParseFloat(up[0], 64)
	}
	entries, _ := os.ReadDir("/sys/class/net")
	for _, en := range entries {
		name := en.Name()
		base := "/sys/class/net/" + name
		speed, _ := strconv.Atoi(read(base + "/speed"))
		_, physicalErr := os.Stat(base + "/device")
		v := InterfaceMetric{Physical: physicalErr == nil, Index: int(number(base + "/ifindex")), Name: name, RxBytes: number(base + "/statistics/rx_bytes"), TxBytes: number(base + "/statistics/tx_bytes"), Speed: speed, State: read(base + "/operstate")}
		dt := m.At.Sub(previous.At).Seconds()
		for _, old := range previous.Interfaces {
			if old.Name == name && old.Index == v.Index && dt > 0 && v.RxBytes >= old.RxBytes && v.TxBytes >= old.TxBytes {
				v.RxMbps = float64(v.RxBytes-old.RxBytes) * 8 / dt / 1e6
				v.TxMbps = float64(v.TxBytes-old.TxBytes) * 8 / dt / 1e6
			}
		}
		m.Interfaces = append(m.Interfaces, v)
	}
	return m, cc
}

type Server struct {
	FirewallDNS           *firewallDNSManager
	PreviewMu             sync.Mutex
	Graphs                *graphRegistry
	ConntrackHealth       *conntrackHealth
	QoS                   *qosMonitor
	QoSRuleMonitor        *qosTrafficRuleMonitor
	DestinationTraffic    *destinationTraffic
	SourceTraffic         *sourceTraffic
	SmartQoSHistory       *smartQoSHistory
	SmartProfiles         *smartProfileMonitors
	SmartProfileErrors    map[int]string
	SmartQoSError         string
	BGPTable              *bgpTableSnapshot
	UnifiedQoS            bool
	QoSRulesError         string
	dashboardSeenAt       time.Time
	ASNScheduler          *asnScheduler
	AuxiliaryConfigReview func(context.Context, Config, bool) error
	ASNMu                 sync.Mutex
	ASNFetch              func(context.Context, uint32) (ASNPrefixResult, error)
	ResourceHistory       *resourceHistory
	TrafficHistory        *trafficHistory
	Netwatch              *netwatchManager
	Diagnostics           diagnosticLocks
	Engine                *Engine
	Token                 string
	Demo                  bool
	mu                    sync.RWMutex
	Metrics               Metrics
	Snapshot              map[string]json.RawMessage
	session               string
	attempts              map[string][]time.Time
	PublicHosts           map[string]bool
}

func (s *Server) dashboardMonitoringActive(now time.Time) bool {
	s.mu.RLock()
	seen := s.dashboardSeenAt
	s.mu.RUnlock()
	return !seen.IsZero() && now.Sub(seen) < 15*time.Second
}
func (s *Server) sample() {
	var prev Metrics
	var pc CPU
	var resources *resourceSampler
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	tick := 0
	for {
		live := s.dashboardMonitoringActive(time.Now())
		if live && resources == nil {
			resources = newResourceSampler()
			tick = 0
		}
		m, cc := s.sampleMonitorCycle(live, prev, pc, resources, tick%8 == 0)
		if !live {
			resources = nil
		}
		prev = m
		pc = cc
		tick++
		<-ticker.C
	}
}
func (s *Server) sampleMonitorCycle(live bool, previous Metrics, pc CPU, resources *resourceSampler, refreshBGP bool) (Metrics, CPU) {
	var m Metrics
	var cc CPU
	if !live {
		m = collectHistoryMetrics(time.Now())
	} else {
		m, cc = collect(previous, pc)
		m.Resources = resources.sample(m.At)
		if s.ConntrackHealth != nil {
			summary := s.ConntrackHealth.summary()
			m.ConntrackHealth = &summary
		}
		snap := map[string]json.RawMessage{}
		for k, args := range map[string][]string{"allAddresses": {"ip", "-j", "addr", "show"}, "addresses": {"ip", "-j", "-4", "addr", "show"}, "routes": {"ip", "-j", "-4", "route", "show", "exact", "0.0.0.0/0"}, "links": {"ip", "-j", "-d", "link", "show"}} {
			out, err := s.Engine.Run(cmd(args...))
			if err == nil && json.Valid([]byte(out)) {
				snap[k] = json.RawMessage(out)
			}
		}
		s.Engine.mu.Lock()
		bgp := s.Engine.Current.BGP.Enabled
		if s.Engine.Pending != nil {
			bgp = s.Engine.Pending.Proposed.BGP.Enabled
		}
		s.Engine.mu.Unlock()
		if bgp && refreshBGP {
			out, err := s.Engine.Run(cmd("vtysh", "-c", "show bgp ipv4 unicast summary json"))
			if err == nil && json.Valid([]byte(out)) {
				m.BGP = json.RawMessage(out)
			} else {
				m.BGPError = "BGP status unavailable"
			}
		} else if bgp {
			m.BGP = previous.BGP
			m.BGPError = previous.BGPError
		}
		s.mu.Lock()
		s.Metrics = m
		s.Snapshot = snap
		s.mu.Unlock()
	}
	if s.TrafficHistory != nil {
		s.TrafficHistory.record(m)
	}
	if s.ResourceHistory != nil {
		s.ResourceHistory.recordSystem(m.At)
	}
	s.observeQoS(m)
	s.observeQoSRuleBudgets(m)
	return m, cc
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}
func decode(w http.ResponseWriter, r *http.Request, v any) error {
	limit := int64(1 << 20)
	if r.URL.Path == "/api/qos/rules" {
		limit = 16 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("one JSON document required")
	}
	return nil
}
func (s *Server) handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	// Remote management requires TLS and an explicitly configured destination host.
	// Source subnets are unrestricted; the host allowlist prevents DNS rebinding.
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	if host != "localhost" && host != "127.0.0.1" && host != "::1" && !(r.TLS != nil && (s.PublicHosts[strings.ToLower(host)] || s.managementHostAllowed(host))) {
		fail(w, 403, errors.New("use a configured HTTPS management address or localhost"))
		return
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if r.Method != "GET" && r.Header.Get("Origin") != "" && r.Header.Get("Origin") != scheme+"://"+r.Host {
		fail(w, 403, errors.New("cross-origin request refused"))
		return
	}
	if r.URL.Path == "/api/login" && r.Method == "POST" {
		var b struct {
			Token string `json:"token"`
		}
		if decode(w, r, &b) != nil {
			fail(w, 400, errors.New("invalid login"))
			return
		}
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		s.mu.Lock()
		now := time.Now()
		if len(s.attempts) >= 4096 {
			for addr, attempts := range s.attempts {
				if len(attempts) == 0 || now.Sub(attempts[len(attempts)-1]) >= time.Minute {
					delete(s.attempts, addr)
				}
			}
			if _, ok := s.attempts[ip]; !ok && len(s.attempts) >= 4096 {
				s.mu.Unlock()
				fail(w, 429, errors.New("login rate limit reached; retry later"))
				return
			}
		}
		recent := []time.Time{}
		for _, at := range s.attempts[ip] {
			if now.Sub(at) < time.Minute {
				recent = append(recent, at)
			}
		}
		if len(recent) >= 10 {
			s.mu.Unlock()
			fail(w, 429, errors.New("too many login attempts; wait one minute"))
			return
		}
		s.attempts[ip] = append(recent, now)
		s.mu.Unlock()
		a := sha256.Sum256([]byte(b.Token))
		t := sha256.Sum256([]byte(s.Token))
		if subtle.ConstantTimeCompare(a[:], t[:]) != 1 {
			fail(w, 401, errors.New("invalid token"))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "natdeck_session", Value: s.session, Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: 28800})
		reply(w, map[string]bool{"ok": true})
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		cookie, err := r.Cookie("natdeck_session")
		if err != nil || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(s.session)) != 1 {
			fail(w, 401, errors.New("login required"))
			return
		}
		s.api(w, r)
		return
	}
	if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	path := r.URL.Path
	if path == "/" {
		path = "/index.html"
	}
	if path == "/dashboard-version.json" {
		raw, err := assets.ReadFile("static/dashboard-version.json")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
		return
	}
	if path != "/index.html" && path != "/app.js" && path != "/style.css" && path != "/console.css" {
		http.NotFound(w, r)
		return
	}
	s.serveDashboardAsset(w, r, path)
}
func (s *Server) api(w http.ResponseWriter, r *http.Request) {
	if s.maintenanceAPI(w, r) || s.firewallDNSAPI(w, r) || s.graphsAPI(w, r) || s.smartProfilesAPI(w, r) || s.smartTrafficAPI(w, r) || s.conntrackHealthAPI(w, r) || s.bgpTableAPI(w, r) || s.smartQoSAPI(w, r) || s.qosTrafficRulesAPI(w, r) || s.qosAPI(w, r) || s.sourceTrafficAPI(w, r) || s.destinationTrafficAPI(w, r) || s.destinationNATAPI(w, r) || s.sourceNATOrderAPI(w, r) || s.asnSchedulerAPI(w, r) || s.asnAPI(w, r) || s.routingRuleStatusAPI(w, r) || s.sourceNATAPI(w, r) || s.tuningAPI(w, r) || s.quicListAPI(w, r) || s.trafficHistoryAPI(w, r) || s.resourceHistoryAPI(w, r) || s.netwatchAPI(w, r) || s.bgpRoutesAPI(w, r) || s.toolsAPI(w, r) {
		return
	}
	e := s.Engine
	switch {
	case r.URL.Path == "/api/routes" && r.Method == "GET":
		dst := r.URL.Query().Get("destination")
		if !prefix(dst, false) {
			fail(w, 400, errors.New("supply an exact canonical IPv4 destination prefix"))
			return
		}
		out, err := e.Run(cmd("ip", "-j", "-4", "route", "show", "exact", dst))
		if err != nil {
			fail(w, 500, err)
			return
		}
		if !json.Valid([]byte(out)) {
			fail(w, 500, errors.New("invalid iproute2 response"))
			return
		}
		reply(w, json.RawMessage(out))
	case r.URL.Path == "/api/status" && r.Method == "GET":
		s.mu.Lock()
		s.dashboardSeenAt = time.Now()
		m, snap := s.Metrics, s.Snapshot
		s.mu.Unlock()
		e.mu.Lock()
		var deadline any
		if e.Pending != nil {
			deadline = e.Pending.Deadline
		}
		revision := configurationDiskRevision(e.Dir)
		e.mu.Unlock()
		replyDashboardConfig(w, r, map[string]any{"metrics": m, "network": snap, "pendingDeadline": deadline, "demo": s.Demo, "configRevision": revision, "maintenanceRestorePending": maintenanceRestorePending()})
	case r.URL.Path == "/api/config" && r.Method == "GET":
		e.mu.Lock()
		c := e.Current
		if e.Pending != nil {
			c = e.Pending.Proposed
		}
		revision := configurationDiskRevision(e.Dir)
		raw, err := json.Marshal(publicConfig(c))
		e.mu.Unlock()
		if err != nil {
			fail(w, 500, errors.New("configuration encoding failed"))
			return
		}
		w.Header().Set("X-Natdeck-Config-Revision", revision)
		replyDashboardJSON(w, r, raw)
	case r.URL.Path == "/api/plan" && r.Method == "POST":
		if !s.PreviewMu.TryLock() {
			fail(w, 409, errors.New("another preview is running; retry shortly"))
			return
		}
		defer s.PreviewMu.Unlock()
		var c Config
		if err := decode(w, r, &c); err != nil {
			fail(w, 400, err)
			return
		}
		p, err := e.previewPlan(r.Context(), c, r.Header.Get("If-Match"))
		if err != nil {
			code := 400
			if errors.Is(err, errConfigurationRevision) {
				code = 409
			}
			fail(w, code, err)
			return
		}
		replyDashboardConfig(w, r, publicPlan(p))
	case r.URL.Path == "/api/apply" && r.Method == "POST":
		if s.Demo {
			fail(w, 403, errors.New("read-only preview mode"))
			return
		}
		var c Config
		if err := decode(w, r, &c); err != nil {
			fail(w, 400, err)
			return
		}
		p, err := e.apply(c, r.Header.Get("If-Match"))
		if err != nil {
			code := 400
			if errors.Is(err, errConfigurationRevision) {
				code = 409
			}
			fail(w, code, err)
			return
		}
		log.Print("configuration applied provisionally")
		replyDashboardConfig(w, r, publicPlan(p))
	case r.URL.Path == "/api/confirm" && r.Method == "POST":
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.Pending == nil {
			fail(w, 409, errors.New("no pending change"))
			return
		}
		if !sameAddress(managementAddress(e.Pending.Previous), managementAddress(e.Pending.Proposed)) {
			target, _ := netip.ParsePrefix(managementAddress(e.Pending.Proposed).CIDR)
			if r.TLS == nil || requestHostname(r.Host) != target.Addr().String() {
				fail(w, 409, errors.New("reconnect to the new HTTPS management address and Keep changes there"))
				return
			}
		}
		if time.Now().After(e.Pending.Deadline) {
			err := e.rollbackLocked()
			fail(w, 409, fmt.Errorf("deadline expired; rollback: %v", err))
			return
		}
		if err := e.save("config.json", e.Pending.Proposed); err != nil {
			fail(w, 500, err)
			return
		}
		if err := os.Remove(filepath.Join(e.Dir, "pending.json")); err != nil {
			fail(w, 500, err)
			return
		}
		previous := e.Pending.Previous
		e.Current = e.Pending.Proposed
		e.Pending = nil
		e.cleanupSourceNATLocked(previous, e.Current)
		log.Print("configuration committed")
		reply(w, map[string]bool{"ok": true})
	case r.URL.Path == "/api/rollback" && r.Method == "POST":
		e.mu.Lock()
		defer e.mu.Unlock()
		if err := e.rollbackLocked(); err != nil {
			fail(w, 500, err)
			return
		}
		log.Print("configuration rolled back")
		reply(w, map[string]bool{"ok": true})
	default:
		fail(w, 404, errors.New("endpoint not found"))
	}
}
func loginSecret(token, password string) (string, error) {
	if password != "" {
		if len(password) < 8 {
			return "", errors.New("dashboard password must contain at least 8 characters")
		}
		return password, nil
	}
	if len(token) < 32 {
		return "", errors.New("NATDECK_TOKEN must contain at least 32 characters when NATDECK_PASSWORD is not configured")
	}
	return token, nil
}

func main() {
	listen := flag.String("listen", "127.0.0.1:9080", "loopback address")
	httpsListen := flag.String("https-listen", "", "optional direct HTTPS listen address")
	tlsCert := flag.String("tls-cert", "", "HTTPS PEM certificate path")
	tlsKey := flag.String("tls-key", "", "HTTPS PEM private key path")
	publicHosts := flag.String("public-hosts", "", "comma-separated IP addresses or DNS names accepted over HTTPS")
	dir := flag.String("state-dir", "/var/lib/natdeck", "state directory")
	demo := flag.Bool("read-only", false, "disable changes")
	restore := flag.Bool("restore", false, "restore managed config after boot, then exit")
	restoreGuardsOnly := flag.Bool("restore-guards", false, "restore forwarding guards only before network startup, then exit")
	render := flag.String("render", "", "validate config file and print generated rules without changes")
	flag.Parse()
	if *render != "" {
		f, err := os.Open(*render)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		d := json.NewDecoder(io.LimitReader(f, 1<<20))
		d.DisallowUnknownFields()
		var c Config
		if err = d.Decode(&c); err != nil {
			log.Fatal(err)
		}
		var current Config
		if saved, readErr := os.ReadFile(filepath.Join(*dir, "config.json")); readErr == nil {
			if err = json.Unmarshal(saved, &current); err != nil {
				log.Fatal("cannot parse saved configuration for credential preservation")
			}
		} else if !os.IsNotExist(readErr) {
			log.Fatal(readErr)
		}
		replyJSON, err := previewConfig(c, current)
		if err != nil {
			log.Fatal(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(replyJSON); err != nil {
			log.Fatal(err)
		}
		return
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		log.Fatal("listen must be a loopback IP:port")
	}
	allowedHosts := map[string]bool{}
	if *httpsListen != "" {
		if *tlsCert == "" || *tlsKey == "" || strings.TrimSpace(*publicHosts) == "" {
			log.Fatal("HTTPS requires tls-cert, tls-key and public-hosts")
		}
		if _, _, err = net.SplitHostPort(*httpsListen); err != nil {
			log.Fatal(err)
		}
		if _, err = tls.LoadX509KeyPair(*tlsCert, *tlsKey); err != nil {
			log.Fatal(err)
		}
		for _, value := range strings.Split(*publicHosts, ",") {
			value = strings.ToLower(strings.TrimSpace(value))
			if value == "" || strings.ContainsAny(value, "/\\ \t\r\n") {
				log.Fatal("invalid public host")
			}
			allowedHosts[value] = true
		}
	} else if *tlsCert != "" || *tlsKey != "" || *publicHosts != "" {
		log.Fatal("set https-listen to enable direct HTTPS")
	}
	if err = os.MkdirAll(*dir, 0700); err != nil {
		log.Fatal(err)
	}
	e := &Engine{Dir: *dir, Run: execute, ManageFRR: true, NATCleanup: cleanupSourceNAT}
	b, err := os.ReadFile(filepath.Join(*dir, "config.json"))
	if err == nil {
		if err = json.Unmarshal(b, &e.Current); err != nil {
			log.Fatal(err)
		}
		if err = validate(e.Current); err != nil {
			log.Fatal(err)
		}
	} else if !os.IsNotExist(err) {
		log.Fatal(err)
	}
	b, err = os.ReadFile(filepath.Join(*dir, "pending.json"))
	if err == nil {
		e.Pending = &Journal{}
		if err = json.Unmarshal(b, e.Pending); err != nil {
			log.Fatal(err)
		}
	} else if !os.IsNotExist(err) {
		log.Fatal(err)
	}
	if *restoreGuardsOnly {
		if *demo {
			log.Fatal("guard restore cannot run read-only")
		}
		configs := []Config{e.Current}
		if e.Pending != nil {
			configs = append(configs, e.Pending.Previous, e.Pending.Proposed)
		}
		if err = e.restoreGuards(configs...); err != nil {
			log.Fatal(err)
		}
		return
	}
	if !*demo {
		if e.Pending != nil {
			err = e.rollbackLocked()
		} else {
			err = e.restoreGuards(e.Current)
		}
		if err != nil {
			log.Fatal(err)
		}
	} else if e.Pending != nil {
		log.Fatal("pending recovery cannot run read-only")
	}
	if *restore {
		if *demo {
			log.Fatal("restore cannot run read-only")
		}
		if err = e.restoreManaged(); err != nil {
			log.Fatal(err)
		}
		return
	}
	token, err := loginSecret(os.Getenv("NATDECK_TOKEN"), os.Getenv("NATDECK_PASSWORD"))
	if err != nil {
		log.Fatal(err)
	}
	session, err := dashboardSession(e.Dir, token)
	if err != nil {
		log.Fatal(err)
	}
	s := &Server{Engine: e, Token: token, Demo: *demo, session: session, attempts: map[string][]time.Time{}, PublicHosts: allowedHosts}
	s.Graphs = newGraphRegistry(filepath.Join(e.Dir, "graphs.json"), *demo)
	s.TrafficHistory = newTrafficHistory(filepath.Join(e.Dir, "traffic-history.json"), *demo)
	s.ResourceHistory = newResourceHistory(filepath.Join(e.Dir, "resource-history.json"), *demo)
	s.attachGraphHistory(s.TrafficHistory, "interfaces", 0)
	s.attachResourceGraphs()
	s.ConntrackHealth = newConntrackHealth(filepath.Join(e.Dir, "conntrack-health.json"), *demo)
	s.ConntrackHealth.start()
	s.Netwatch = newNetwatchManager(filepath.Join(e.Dir, "netwatch.json"), *demo)
	s.UnifiedQoS = true
	s.restoreQoS()
	s.restoreQoSTrafficRules()
	s.restoreSmartQoS()
	s.SmartProfiles = &smartProfileMonitors{Histories: map[int]*smartQoSHistory{}}
	s.SmartQoSHistory = newSmartQoSHistory(filepath.Join(e.Dir, "qos-smart-history.json"), *demo)
	s.attachGraphHistory(s.SmartQoSHistory.History, "qos", 0)
	s.startSmartTraffic()
	s.DestinationTraffic = newDestinationTraffic(destinationTrafficPath(e.Dir), *demo)
	s.attachGraphHistory(s.DestinationTraffic.History, "destination-nat", 0)
	s.startDestinationTraffic()
	s.SourceTraffic = newSourceTraffic(sourceTrafficPath(e.Dir), *demo)
	s.attachGraphHistory(s.SourceTraffic.History, "source-nat", 0)
	s.startSourceTraffic()
	s.ASNScheduler = newASNScheduler(s)
	s.FirewallDNS = newFirewallDNSManager(s)
	go s.sample()
	go func() {
		for {
			time.Sleep(time.Second)
			e.mu.Lock()
			if e.Pending != nil && time.Now().After(e.Pending.Deadline) {
				if err := e.rollbackLocked(); err != nil {
					log.Printf("ROLLBACK ERROR: %v", err)
				}
			}
			e.mu.Unlock()
		}
	}()
	server := &http.Server{Addr: *listen, Handler: http.HandlerFunc(s.handler), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8192}
	log.Printf("Natdeck listening on %s; read-only=%v", *listen, *demo)
	errorsCh := make(chan error, 2)
	go func() { errorsCh <- server.ListenAndServe() }()
	if *httpsListen != "" {
		secureServer := &http.Server{Addr: *httpsListen, Handler: http.HandlerFunc(s.handler), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8192}
		log.Printf("Natdeck HTTPS listening on %s", *httpsListen)
		go func() { errorsCh <- secureServer.ListenAndServeTLS(*tlsCert, *tlsKey) }()
	}
	shutdownSignals := make(chan os.Signal, 1)
	signal.Notify(shutdownSignals, syscall.SIGTERM, syscall.SIGINT)
	select {
	case err := <-errorsCh:
		s.FirewallDNS.close()
		s.ASNScheduler.close()
		s.Netwatch.close()
		s.TrafficHistory.flush()
		s.ResourceHistory.flush()
		s.ConntrackHealth.close()
		s.SmartQoSHistory.close()
		s.DestinationTraffic.close()
		s.SourceTraffic.close()
		s.closeExtraSmartHistory()
		log.Fatal(err)
	case <-shutdownSignals:
		s.FirewallDNS.close()
		s.ASNScheduler.close()
		s.Netwatch.close()
		s.TrafficHistory.flush()
		s.ResourceHistory.flush()
		s.ConntrackHealth.close()
		s.SmartQoSHistory.close()
		s.DestinationTraffic.close()
		s.SourceTraffic.close()
		s.closeExtraSmartHistory()
	}
}
