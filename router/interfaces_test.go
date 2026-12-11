package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func kernelInterfaceUp(t *testing.T, name string) bool {
	t.Helper()
	out := mustRun(t, cmd("ip", "-j", "link", "show", "dev", name))
	var links []runtimeLink
	if err := json.Unmarshal([]byte(out), &links); err != nil || len(links) != 1 {
		t.Fatalf("read link flags: %s, %v", out, err)
	}
	for _, flag := range links[0].Flags {
		if flag == "UP" {
			return true
		}
	}
	return false
}

func TestKernelInterfaceLifecycle(t *testing.T) {
	e := kernelEngine(t)
	disabled := Config{Interfaces: []InterfaceState{{Name: "eth0", Disabled: true}}}
	if _, err := e.apply(disabled); err != nil {
		t.Fatal(err)
	}
	if kernelInterfaceUp(t, "eth0") {
		t.Fatal("disable did not lower administrative link flag")
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if !kernelInterfaceUp(t, "eth0") {
		t.Fatal("disable rollback did not restore previous link flag")
	}
	if _, err := e.apply(disabled); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	if len(e.Current.Interfaces) != 1 || !e.Current.Interfaces[0].Disabled {
		t.Fatal("disabled preference was not saved")
	}
	// The rollback must follow runtime flags, even when saved state differs.
	mustRun(t, cmd("ip", "link", "set", "dev", "eth0", "up"))
	if _, err := e.apply(disabled); err != nil {
		t.Fatal(err)
	}
	if kernelInterfaceUp(t, "eth0") {
		t.Fatal("saved disabled preference was not reconciled")
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if !kernelInterfaceUp(t, "eth0") {
		t.Fatal("rollback restored saved state instead of observed runtime flag")
	}
	restarted := &Engine{Dir: e.Dir, Current: e.Current, Run: execute}
	if err := restarted.restoreManaged(); err != nil {
		t.Fatal(err)
	}
	e = restarted
	if kernelInterfaceUp(t, "eth0") || !e.Current.Interfaces[0].Disabled {
		t.Fatal("boot restore did not retain and apply saved disabled preference")
	}
	enabled := Config{Interfaces: []InterfaceState{{Name: "eth0"}}}
	if _, err := e.apply(enabled); err != nil {
		t.Fatal(err)
	}
	if !kernelInterfaceUp(t, "eth0") {
		t.Fatal("enable did not raise interface")
	}
	if err := e.rollbackLocked(); err != nil {
		t.Fatal(err)
	}
	if kernelInterfaceUp(t, "eth0") {
		t.Fatal("enable rollback did not restore down flag")
	}
	// Removing the preference leaves the current interface untouched.
	if _, err := e.apply(Config{}); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	if kernelInterfaceUp(t, "eth0") || len(e.Current.Interfaces) != 0 {
		t.Fatal("omitted interface setting unexpectedly changed the link")
	}
	if _, err := e.apply(enabled); err != nil {
		t.Fatal(err)
	}
	keepForTest(t, e)
	if !kernelInterfaceUp(t, "eth0") || e.Current.Interfaces[0].Disabled {
		t.Fatal("enabled state not applied and saved")
	}
}

func TestKernelManagementInterfaceProtection(t *testing.T) {
	e := kernelEngine(t)
	mustRun(t, cmd("ip", "link", "add", "link", "eth0", "name", "eth0.10", "type", "vlan", "id", "10"))
	mustRun(t, cmd("ip", "link", "set", "dev", "eth0.10", "up"))
	mustRun(t, cmd("ip", "addr", "add", "111.1.1.30/24", "dev", "eth0.10"))
	for _, name := range []string{"eth0.10", "eth0"} {
		c := Config{Interfaces: []InterfaceState{{Name: name, Disabled: true}}}
		if _, err := e.apply(c); err == nil || !strings.Contains(err.Error(), "management") {
			t.Fatalf("management link or parent %s was not protected: %v", name, err)
		}
		if !kernelInterfaceUp(t, name) || e.Pending != nil {
			t.Fatal("rejected management change affected runtime")
		}
	}
	if out := mustRun(t, cmd("ip", "-4", "addr", "show", "dev", "eth0.10")); !strings.Contains(out, "111.1.1.30/24") {
		t.Fatal("management IP changed during rejected apply")
	}
}

func TestInterfaceStateValidation(t *testing.T) {
	for _, c := range []Config{
		{Interfaces: []InterfaceState{{Name: "lo", Disabled: true}}},
		{Interfaces: []InterfaceState{{Name: "enp130s0f1", Disabled: true}}},
		{Interfaces: []InterfaceState{{Name: "eth0"}, {Name: "eth0", Disabled: true}}},
		{Interfaces: []InterfaceState{{Name: "eth0.10", Disabled: true}}, VLANs: []VLAN{{Name: "eth0.10", Parent: "eth0", ID: 10}}},
	} {
		if err := validate(c); err == nil {
			t.Fatalf("invalid interface state accepted: %+v", c.Interfaces)
		}
	}
	if err := validate(Config{Interfaces: []InterfaceState{{Name: "enp130s0f1"}, {Name: "eth0", Disabled: true}}}); err != nil {
		t.Fatal("valid enabled management and disabled spare interface rejected: ", err)
	}
}

func TestManagementBridgePortProtection(t *testing.T) {
	e := &Engine{Run: func(c Command) (string, error) {
		switch strings.Join(c.Args, " ") {
		case "ip -j -d link show":
			return `[{"ifindex":2,"ifname":"eth0","flags":["UP"],"master":"br0"},{"ifindex":3,"ifname":"br0","flags":["UP"]}]`, nil
		case "ip -j -4 addr show":
			return `[{"ifname":"br0","addr_info":[{"local":"111.1.1.30"}]}]`, nil
		default:
			return "", fmt.Errorf("unexpected command: %v", c.Args)
		}
	}}
	if _, _, err := e.interfaceSteps(Config{Interfaces: []InterfaceState{{Name: "eth0", Disabled: true}}}); err == nil || !strings.Contains(err.Error(), "management") {
		t.Fatalf("member supporting management bridge was not protected: %v", err)
	}
}
