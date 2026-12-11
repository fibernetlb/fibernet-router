package main

import (
	"errors"
	"strings"
	"testing"
)

func TestAutomaticVLANInterface(t *testing.T) {
	if got := autoVLANName("enp130s0f1", 100); got != "enp130s0f1.100" {
		t.Fatal(got)
	}
	if got := autoVLANName("enp130s0f1", 4094); len(got) > 15 || !validIface(got) {
		t.Fatal(got)
	}
	a, b := autoVLANName("verylongparent0", 4094), autoVLANName("verylongparent1", 4094)
	if len(a) > 15 || !validIface(a) || a == b || !strings.HasSuffix(a, ".4094") {
		t.Fatalf("fallbacks: %s %s", a, b)
	}
	if autoVLANName("eth0", 0) != "" || autoVLANName("bad;port", 10) != "" {
		t.Fatal("invalid input must not generate a usable interface")
	}
}
func TestVLANNormalizationPreservesOverrides(t *testing.T) {
	e := &Engine{}
	c := Config{VLANs: []VLAN{{Name: "manual100", Parent: "eth0", ID: 100, Label: " Customers "}, {Parent: "eth0", ID: 200, AutoInterface: true}}}
	normalized := e.normalize(c)
	if normalized.VLANs[0].Name != "manual100" || normalized.VLANs[0].Label != "Customers" || normalized.VLANs[1].Name != "eth0.200" {
		t.Fatal(normalized)
	}
	if c.VLANs[0].Label != " Customers " || c.VLANs[1].Name != "" {
		t.Fatal("normalization must not mutate a shared config slice")
	}
}
func TestVLANLabelChangeDoesNotRecreateInterface(t *testing.T) {
	e := &Engine{Current: Config{VLANs: []VLAN{{Name: "eth0.100", Parent: "eth0", ID: 100, Label: "Old name"}}}, Run: func(c Command) (string, error) {
		if strings.Join(c.Args, " ") == "ip -j -d link show dev eth0.100" {
			return `[{"ifalias":"Old name"}]`, nil
		}
		return "", errors.New("unexpected kernel operation")
	}}
	p, err := e.plan(Config{VLANs: []VLAN{{Name: "eth0.100", Parent: "eth0", ID: 100, Label: "New name", AutoInterface: true}}})
	if err != nil || len(p.Steps) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
	if strings.Join(p.Steps[0].Do.Args, " ") != "ip link set dev eth0.100 alias New name" || p.Steps[0].Undo.Args[len(p.Steps[0].Undo.Args)-1] != "Old name" {
		t.Fatal(p.Steps)
	}
	if validVLANLabel("bad\nname") || validVLANLabel(strings.Repeat("a", 65)) {
		t.Fatal("invalid labels accepted")
	}
}
