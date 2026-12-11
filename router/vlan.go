package main

import (
	"fmt"
	"hash/fnv"
	"strings"
	"unicode"
	"unicode/utf8"
)

func autoVLANName(parent string, id int) string {
	if !validIface(parent) || id < 1 || id > 4094 {
		return ""
	}
	name := fmt.Sprintf("%s.%d", parent, id)
	if len(name) <= 15 {
		return name
	}
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(parent))
	return fmt.Sprintf("v%08x.%d", hash.Sum32(), id)
}
func validVLANLabel(label string) bool {
	return utf8.RuneCountInString(label) <= 64 && len(label) <= 240 && strings.IndexFunc(label, unicode.IsControl) < 0
}
func vlanIdentity(a, b VLAN) bool { return a.Name == b.Name && a.Parent == b.Parent && a.ID == b.ID }
func findVLAN(vlans []VLAN, v VLAN) (VLAN, bool) {
	for _, existing := range vlans {
		if vlanIdentity(existing, v) {
			return existing, true
		}
	}
	return VLAN{}, false
}
