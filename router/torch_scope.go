package main

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

type torchScopeRequest struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}
type torchPrefixIndex map[netip.Prefix]bool

func torchIndex(rows []string) (torchPrefixIndex, error) {
	if len(rows) > 8194 {
		return nil, errors.New("Torch scope exceeds 8194 prefixes per field")
	}
	result := torchPrefixIndex{}
	for _, text := range rows {
		p, e := netip.ParsePrefix(text)
		if e != nil || !p.Addr().Is4() || p != p.Masked() {
			return nil, errors.New("Torch scope has an invalid IPv4 prefix")
		}
		result[p] = true
	}
	return result, nil
}
func (index torchPrefixIndex) contains(text string) bool {
	if len(index) == 0 {
		return false
	}
	a, e := netip.ParseAddr(text)
	if e != nil || !a.Is4() {
		return false
	}
	for bits := 32; bits >= 0; bits-- {
		if index[netip.PrefixFrom(a, bits).Masked()] {
			return true
		}
	}
	return false
}

type torchCaptureScope struct {
	sources, destinations, excludedSources, excludedDestinations, either torchPrefixIndex
	transport                                                            TransportMatch
	protocols                                                            map[int]bool
	specified                                                            bool
	sourcePorts, destinationPorts                                        []torchPortRange
}

func (s *torchCaptureScope) matches(p torchPacket) bool {
	if p.macProtocol != "ip" {
		return false
	}
	if s.specified && !s.protocols[int(p.key.protocol)] {
		return false
	}
	if !torchPortMatches(s.sourcePorts, p.key.sourcePort) || !torchPortMatches(s.destinationPorts, p.key.destinationPort) {
		return false
	}
	src, dst := p.key.source, p.key.destination
	if len(s.either) > 0 {
		return s.either.contains(src) || s.either.contains(dst)
	}
	return (len(s.sources) == 0 || s.sources.contains(src)) && (len(s.destinations) == 0 || s.destinations.contains(dst)) && !s.excludedSources.contains(src) && !s.excludedDestinations.contains(dst)
}
func resolveTorchScope(c Config, r torchRequest) (torchRequest, error) {
	if r.Scope == nil {
		return r, nil
	}
	if !r.MikroTik {
		return r, errors.New("scoped Torch requires the bidirectional capture mode")
	}
	if len(r.Scope.Name) == 0 || len(r.Scope.Name) > 256 {
		return r, errors.New("invalid Torch scope name")
	}
	c = resolveAddressListMatches(c)
	scope := &torchCaptureScope{}
	var sources, destinations, excludedSources, excludedDestinations, either []string
	ingress := ""
	found := false
	switch r.Scope.Kind {
	case "source-nat":
		for _, rule := range c.SourceNATRules {
			if rule.Name == r.Scope.Name {
				found = true
				scope.transport = rule.TransportMatch
				ingress = rule.Ingress
				if len(rule.Ingresses) > 0 {
					if !containsIngress(rule.Ingress, rule.Ingresses, r.Interface) {
						return r, errors.New("select one of this rule's client interfaces for Torch")
					}
					ingress = r.Interface
				}
				sources = sourceNATSources(rule)
				destinations = rule.Destinations
				m := protectAnySource(resolvedMatchExclusions(c, rule.ASNMatch), sources)
				excludedSources = m.SourceExcludedSubnets
				excludedDestinations = m.DestinationExcludedSubnets
				break
			}
		}
	case "policy":
		for _, rule := range allPolicyRules(c) {
			if rule.Name == r.Scope.Name {
				found = true
				scope.transport = rule.TransportMatch
				ingress = rule.Ingress
				if len(rule.Ingresses) > 0 {
					if !containsIngress(rule.Ingress, rule.Ingresses, r.Interface) {
						return r, errors.New("select one of this rule's client interfaces for Torch")
					}
					ingress = r.Interface
				}
				sources = policySources(rule)
				destinations = rule.Destinations
				excludedSources = rule.SourceExcludedSubnets
				excludedDestinations = rule.DestinationExcludedSubnets
				break
			}
		}
	case "address-list":
		for _, list := range c.AddressLists {
			if list.Name == r.Scope.Name {
				found = true
				either = list.Subnets
				break
			}
		}
	case "vrf-client":
		for _, client := range c.VRFClients {
			if client.Name == r.Scope.Name {
				found = true
				ingress = client.Ingress
				sources = client.Sources
				break
			}
		}
	default:
		return r, errors.New("unsupported Torch scope")
	}
	if !found {
		return r, fmt.Errorf("Torch selection %q is not in the applied configuration; save and apply it first", r.Scope.Name)
	}
	if ingress != "" && r.Interface != ingress {
		return r, fmt.Errorf("select client ingress %s to monitor this rule before NAT", ingress)
	}
	var err error
	fields := []struct {
		rows   []string
		target *torchPrefixIndex
	}{{sources, &scope.sources}, {destinations, &scope.destinations}, {excludedSources, &scope.excludedSources}, {excludedDestinations, &scope.excludedDestinations}, {either, &scope.either}}
	for _, field := range fields {
		*field.target, err = torchIndex(field.rows)
		if err != nil {
			return r, err
		}
	}
	protocol, err := transportProtocol(scope.transport.Protocol)
	if err != nil {
		return r, err
	}
	scope.specified = protocol != ""
	scope.protocols = map[int]bool{}
	if protocol != "" {
		for _, name := range strings.Split(protocol, ",") {
			number, _ := torchProtocol(name)
			scope.protocols[number] = true
		}
	}
	scope.sourcePorts, err = transportPorts(scope.transport.SourcePorts)
	if err != nil {
		return r, err
	}
	scope.destinationPorts, err = transportPorts(scope.transport.DestinationPorts)
	if err != nil {
		return r, err
	}
	r.scopeFilter = scope
	return r, nil
}
