package main

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

var bgpPasswordPattern = regexp.MustCompile(`^[A-Za-z0-9@%_+=:,./!#-]{1,80}$`)
var frrPasswordLine = regexp.MustCompile(`(?m)(\bneighbor[ \t]+[^ \t\r\n]+[ \t]+password[ \t]+)([^\r\n]*)`)

func validAddressInterface(a Address) bool {
	if a.Interface != "lo" {
		return validIface(a.Interface)
	}
	p, err := netip.ParsePrefix(a.CIDR)
	if err != nil || p.Bits() != 32 || !ipv4(p.Addr().String()) || p.Addr().IsLinkLocalUnicast() {
		return false
	}
	first := p.Addr().As4()[0]
	return first != 0 && first < 224
}

func validateAdvancedNeighbor(n Neighbor) error {
	if n.UpdateSource != "" && !(ipv4(n.UpdateSource) || n.UpdateSource == "lo" || validIface(n.UpdateSource)) {
		return errors.New("BGP update source must be a unicast IPv4 address or interface name")
	}
	if n.EBGPMultihop < 0 || n.EBGPMultihop > 255 {
		return errors.New("BGP multihop TTL must be 0 (unset) or 1–255")
	}
	if n.ExportPrepend < 0 || n.ExportPrepend > 10 {
		return errors.New("BGP export prepend must be 0–10 repetitions of the local ASN")
	}
	if n.Password != "" && !bgpPasswordPattern.MatchString(n.Password) {
		return errors.New("BGP password must be 1–80 ASCII letters/digits or @%_+=:,./!#- without spaces")
	}
	if n.ClearPassword && n.Password != "" {
		return errors.New("choose a new BGP password or clear the saved password, not both")
	}
	return nil
}

// HTTP input is a patch for each peer's secret, keyed by instance and peer IPv4 address.
// Persistence uses resolved secrets and never stores write-only operation flags.
func resolveBGPSecrets(c, current Config) (Config, error) {
	if c.BGP.Neighbors != nil {
		c.BGP.Neighbors = append([]Neighbor{}, c.BGP.Neighbors...)
	}
	for i := range c.BGP.Neighbors {
		n := &c.BGP.Neighbors[i]
		if err := validateAdvancedNeighbor(*n); err != nil {
			return c, err
		}
		if n.ClearPassword {
			n.Password = ""
		} else if n.Password == "" {
			for _, old := range current.BGP.Neighbors {
				if old.Address == n.Address && old.Instance == n.Instance {
					n.Password = old.Password
					break
				}
			}
		}
		n.ClearPassword = false
		n.PasswordSet = false
	}
	return c, nil
}

func publicConfig(c Config) Config {
	if c.BGP.Neighbors != nil {
		c.BGP.Neighbors = append([]Neighbor{}, c.BGP.Neighbors...)
	}
	for i := range c.BGP.Neighbors {
		n := &c.BGP.Neighbors[i]
		n.PasswordSet = n.Password != ""
		n.Password = ""
		n.ClearPassword = false
	}
	return c
}

func redactFRR(text string) string { return frrPasswordLine.ReplaceAllString(text, "${1}[REDACTED]") }

func safeBGPError(err error, configs ...Config) error {
	if err == nil {
		return nil
	}
	message := redactFRR(err.Error())
	secrets := []string{}
	for _, c := range configs {
		for _, n := range c.BGP.Neighbors {
			if n.Password != "" {
				secrets = append(secrets, n.Password)
			}
		}
	}
	sort.SliceStable(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	for _, secret := range secrets {
		message = strings.ReplaceAll(message, secret, "[REDACTED]")
	}
	return errors.New(message)
}

func (e *Engine) protectedError(err error, configs ...Config) error {
	configs = append(configs, e.Current)
	if e.Pending != nil {
		configs = append(configs, e.Pending.Previous, e.Pending.Proposed)
	}
	return safeBGPError(err, configs...)
}

// Plans retain executable commands internally, but only this deep-redacted copy
// is sent to clients. Old FRR file contents can contain secrets absent in Current.
func publicPlan(p Plan) Plan {
	secrets := []string{}
	collect := func(text string) {
		for _, match := range frrPasswordLine.FindAllStringSubmatch(text, -1) {
			secrets = append(secrets, match[2])
		}
	}
	var scan func(Command)
	scan = func(c Command) {
		collect(c.Input)
		for _, child := range c.Sequence {
			scan(child)
		}
	}
	collect(p.FRR)
	for _, s := range p.Steps {
		scan(s.Do)
		scan(s.Undo)
	}
	sort.SliceStable(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	redact := func(text string) string {
		text = redactFRR(text)
		for _, secret := range secrets {
			text = strings.ReplaceAll(text, secret, "[REDACTED]")
		}
		return text
	}
	var command func(Command) Command
	command = func(c Command) Command {
		c.Input = redact(c.Input)
		c.File = redact(c.File)
		c.Args = append([]string(nil), c.Args...)
		for i := range c.Args {
			c.Args[i] = redact(c.Args[i])
		}
		c.Sequence = append([]Command(nil), c.Sequence...)
		for i := range c.Sequence {
			c.Sequence[i] = command(c.Sequence[i])
		}
		return c
	}
	p.Steps = append([]Step(nil), p.Steps...)
	for i := range p.Steps {
		p.Steps[i].Description = redact(p.Steps[i].Description)
		p.Steps[i].Do = command(p.Steps[i].Do)
		p.Steps[i].Undo = command(p.Steps[i].Undo)
	}
	p.FRR = redact(p.FRR)
	p.NFT = redact(p.NFT)
	p.PolicyNFT = redact(p.PolicyNFT)
	p.GuardNFT = redact(p.GuardNFT)
	p.Warnings = append([]string(nil), p.Warnings...)
	for i := range p.Warnings {
		p.Warnings[i] = redact(p.Warnings[i])
	}
	return p
}

func previewConfig(c, current Config) (map[string]string, error) {
	resolved, err := resolveBGPSecrets(c, current)
	if err != nil {
		return nil, safeBGPError(err, c, current)
	}
	if err = validate(resolved); err != nil {
		return nil, safeBGPError(err, c, current)
	}
	result:=map[string]string{"guardNft": guardNFT(resolved), "policyNft": policyNFT(resolved), "nft": configuredNFT(resolved), "frr": redactFRR(frrRules(resolved.BGP, forwardingWanted(resolved)))}
 if len(resolved.DestinationNATRules)>0 {result["destinationNatNft"]=destinationNATNFT(resolved)}
 if len(resolved.SourceNATRules)>0 {result["sourceNatNft"]=sourceNATNFT(resolved)}
 return result,nil
}

func frrCommand(c Command) bool {
	if len(c.Args) == 0 {
		return false
	}
	return c.Args[0] == "vtysh" || (c.Args[0] == "systemctl" && len(c.Args) > 2 && c.Args[2] == "frr")
}

func (e *Engine) plan(c Config) (Plan, error) {
	resolved, err := resolveBGPSecrets(c, e.Current)
	if err != nil {
		return Plan{}, e.protectedError(err, c)
	}
	p, err := e.planResolved(resolved)
	return p, e.protectedError(err, c, resolved)
}

func advancedFRRNeighbor(b *strings.Builder, n Neighbor) {
	if n.UpdateSource != "" {
		fmt.Fprintf(b, " neighbor %s update-source %s\n", n.Address, n.UpdateSource)
	}
	if n.EBGPMultihop > 0 {
		fmt.Fprintf(b, " neighbor %s ebgp-multihop %d\n", n.Address, n.EBGPMultihop)
	}
	if n.Password != "" {
		fmt.Fprintf(b, " neighbor %s password %s\n", n.Address, n.Password)
	}
}
