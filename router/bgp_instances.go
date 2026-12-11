package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type BGPInstance struct {
 ItemNotes

	Name                 string   `json:"name"`
	ASN                  uint32   `json:"asn"`
	RouterID             string   `json:"routerId"`
	VRF                  string   `json:"vrf,omitempty"`
	Networks             []string `json:"networks"`
	Disabled             bool     `json:"disabled,omitempty"`
	NoNetworkImportCheck bool     `json:"noNetworkImportCheck,omitempty"`
}
type BGPExportRule struct {
 ItemNotes
	Prefix      string   `json:"prefix"`
	Communities []string `json:"communities"`
	Additive    bool     `json:"additive,omitempty"`
}

func validCommunity(s string) bool {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return false
	}
	for _, part := range parts {
		n, err := strconv.ParseUint(part, 10, 16)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return false
		}
	}
	return true
}
func validateBGP(b BGP) error {
	if len(b.Instances) > 16 {
		return errors.New("BGP supports at most 16 named instances")
	}
	names := map[string]BGPInstance{}
	activeVRFs := map[string]bool{}
	checkContext := func(asn uint32, id string, networks []string) error {
		if asn == 0 || !ipv4(id) || len(networks) > 256 {
			return errors.New("BGP instance requires an ASN, IPv4 router ID and at most 256 networks")
		}
		seen := map[string]bool{}
		for _, p := range networks {
			if !prefix(p, false) || seen[p] {
				return errors.New("BGP networks must be unique canonical IPv4 prefixes")
			}
			seen[p] = true
		}
		return nil
	}
	if b.Enabled && !b.DefaultDisabled {
		if err := checkContext(b.ASN, b.RouterID, b.Networks); err != nil {
			return err
		}
		activeVRFs[""] = true
	}
	for _, i := range b.Instances {
		if strings.TrimSpace(i.Name) != i.Name || i.Name == "" || !validVLANLabel(i.Name) {
			return errors.New("BGP instances require unique single-line names of up to 64 characters")
		}
		if _, ok := names[i.Name]; ok {
			return errors.New("duplicate BGP instance name")
		}
		if i.VRF != "" && !validIface(i.VRF) {
			return errors.New("BGP VRF must be a valid Linux interface name; leave empty for the default routing context")
		}
		if err := checkContext(i.ASN, i.RouterID, i.Networks); err != nil {
			return err
		}
		names[i.Name] = i
		if b.Enabled && !i.Disabled {
			if activeVRFs[i.VRF] {
				return errors.New("enabled BGP instances need distinct routing contexts; choose an existing VRF or disable the other default instance")
			}
			activeVRFs[i.VRF] = true
		}
	}
	peers := map[string]bool{}
	for _, n := range b.Neighbors {
		if n.Name != "" && (strings.TrimSpace(n.Name) != n.Name || !validVLANLabel(n.Name)) {
			return errors.New("BGP peer name must be a single line of up to 64 characters")
		}
		if err := validateAdvancedNeighbor(n); err != nil {
			return err
		}
		if n.Instance != "" {
			if _, ok := names[n.Instance]; !ok {
				return errors.New("BGP neighbor references an unknown instance")
			}
		}
		key := n.Instance + "/" + n.Address
		if !ipv4(n.Address) || n.RemoteAS == 0 || peers[key] {
			return errors.New("invalid BGP neighbor or duplicate peer within its instance")
		}
		peers[key] = true
		if n.UnlimitedPrefixes {
			if n.MaxPrefixes != 0 {
				return errors.New("unlimited BGP prefixes requires maximum-prefix 0")
			}
		} else if n.MaxPrefixes < 1 || n.MaxPrefixes > 2000000 {
			return errors.New("BGP maximum-prefix must be 1–2000000 or explicitly unlimited")
		}
		if n.ImportMode != "" && n.ImportMode != "exact" && n.ImportMode != "all" {
			return errors.New("BGP import mode must be exact or all")
		}
		if n.ImportMode == "all" && len(n.Import) > 0 {
			return errors.New("accept-all BGP import cannot also contain an exact prefix list")
		}
		if len(n.Import) > 256 || len(n.Export) > 256 || len(n.ExportRules) > 256 {
			return errors.New("too many BGP policy prefixes or community rules")
		}
		allowed := map[string]bool{}
		for _, p := range append(append([]string{}, n.Import...), n.Export...) {
			if !prefix(p, false) {
				return errors.New("invalid BGP policy prefix")
			}
		}
		for _, p := range n.Export {
			if allowed[p] {
				return errors.New("duplicate BGP export prefix")
			}
			allowed[p] = true
		}
		seenRules := map[string]bool{}
		for _, r := range n.ExportRules {
			if !allowed[r.Prefix] || seenRules[r.Prefix] || len(r.Communities) == 0 || len(r.Communities) > 32 {
				return errors.New("community rules need a unique allowed export prefix and 1–32 communities")
			}
			seenRules[r.Prefix] = true
			seen := map[string]bool{}
			for _, c := range r.Communities {
				if !validCommunity(c) || seen[c] {
					return errors.New("standard communities must be unique canonical ASN:value pairs with each number 0–65535")
				}
				seen[c] = true
			}
		}
	}
	return nil
}

func renderExportPolicy(b *strings.Builder, asn uint32, index int, n Neighbor) {
	if n.ExportPrepend == 0 && len(n.ExportRules) == 0 {
		return
	}
	path := strings.TrimSpace(strings.Repeat(strconv.FormatUint(uint64(asn), 10)+" ", n.ExportPrepend))
	prepend := func() {
		if path != "" {
			fmt.Fprintf(b, " set as-path prepend %s\n", path)
		}
	}
	if len(n.ExportRules) == 0 {
		fmt.Fprintf(b, "route-map ND-%d-EXPORT permit 10\n match ip address prefix-list ND-%d-OUT\n", index, index)
		prepend()
		b.WriteString("exit\n")
		return
	}
	for j, r := range n.ExportRules {
		fmt.Fprintf(b, "ip prefix-list ND-%d-COMM-%d seq 10 permit %s\nroute-map ND-%d-EXPORT permit %d\n match ip address prefix-list ND-%d-COMM-%d\n set community %s", index, j, r.Prefix, index, (j+1)*10, index, j, strings.Join(r.Communities, " "))
		if r.Additive {
			b.WriteString(" additive")
		}
		b.WriteString("\n")
		prepend()
		b.WriteString("exit\n")
	}
	fmt.Fprintf(b, "route-map ND-%d-EXPORT permit 10000\n match ip address prefix-list ND-%d-OUT\n", index, index)
	prepend()
	b.WriteString("exit\n")
	fmt.Fprintf(b, "route-map ND-%d-EXPORT deny 10010\nexit\n", index)
}

func frrRules(b BGP, forwarding ...bool) string {
	base := b
	base.Instances = nil
	base.Neighbors = nil
	for _, n := range b.Neighbors {
		if n.Instance == "" {
			base.Neighbors = append(base.Neighbors, n)
		}
	}
	base.Enabled = b.Enabled && !b.DefaultDisabled
	result := legacyFRRRules(base, forwarding...)
	if !b.Enabled {
		return result
	}
	for index, i := range b.Instances {
		if i.Disabled {
			continue
		}
		part := BGP{Enabled: true, ASN: i.ASN, RouterID: i.RouterID, Networks: i.Networks, NoNetworkImportCheck: i.NoNetworkImportCheck}
		for _, n := range b.Neighbors {
			if n.Instance == i.Name {
				part.Neighbors = append(part.Neighbors, n)
			}
		}
		fragment := legacyFRRRules(part, forwarding...)
		fragment = strings.SplitN(fragment, "!\n", 2)[1]
		fragment = strings.ReplaceAll(fragment, "ND-", fmt.Sprintf("NDI-%d-", index))
		if i.VRF != "" {
			fragment = strings.Replace(fragment, fmt.Sprintf("router bgp %d\n", i.ASN), fmt.Sprintf("router bgp %d vrf %s\n", i.ASN, i.VRF), 1)
		}
		result += fragment
	}
	return result
}

func (e *Engine) validateBGPContexts(b BGP, planned ...[]VRF) error {
	if !b.Enabled {
		return nil
	}
	required := map[string]bool{}
	for _, i := range b.Instances {
		if !i.Disabled && i.VRF != "" {
			required[i.VRF] = true
		}
	}
	if len(required) == 0 {
		return nil
	}
	output, err := e.Run(cmd("ip", "-j", "-d", "link", "show"))
	if err != nil {
		return err
	}
	var links []struct {
		Name string `json:"ifname"`
		Info struct {
			Kind string `json:"info_kind"`
			Data struct {
				Table int `json:"table"`
			} `json:"info_data"`
		} `json:"linkinfo"`
	}
	if err = json.Unmarshal([]byte(output), &links); err != nil {
		return err
	}
	tables := map[int]bool{}
	for _, l := range links {
		if required[l.Name] {
			if l.Info.Kind != "vrf" || l.Info.Data.Table <= 0 || l.Info.Data.Table == 253 || l.Info.Data.Table == 254 || l.Info.Data.Table == 255 || tables[l.Info.Data.Table] {
				return errors.New("BGP context must be an existing VRF with its own nonreserved routing table")
			}
			tables[l.Info.Data.Table] = true
			delete(required, l.Name)
		}
	}
	for _, group := range planned {
		for _, v := range group {
			delete(required, v.Name)
		}
	}
	if len(required) > 0 {
		return errors.New("create and configure the selected Linux VRF before enabling its BGP instance; the dashboard does not move interfaces or create route leaks")
	}
	return nil
}
