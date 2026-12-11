package main

import (
	"encoding/json"
	"errors"
	"fmt"
)

type InterfaceState struct {
 ItemNotes

	Name     string `json:"name"`
	Disabled bool   `json:"disabled"`
	VRF      string `json:"vrf,omitempty"`
}

type runtimeLink struct {
	Index       int      `json:"ifindex"`
	Name        string   `json:"ifname"`
	Flags       []string `json:"flags"`
	ParentIndex int      `json:"link_index"`
	Parent      string   `json:"link"`
	Master      string   `json:"master"`
	Type        string   `json:"link_type"`
	Info struct { Kind string `json:"info_kind"` } `json:"linkinfo"`
}

func validateInterfaceStates(c Config) error {
	if len(c.Interfaces) > 128 {
		return errors.New("too many network interface settings")
	}
	seen := map[string]bool{}
	for _, item := range c.Interfaces {
		if !validIface(item.Name) || seen[item.Name] {
			return errors.New("invalid or duplicate network interface")
		}
		seen[item.Name] = true
		if item.VRF != "" {
			if _,ok:=configuredVRF(c,item.VRF);!ok {return errors.New("network interface references an unknown managed VRF")}
			if item.Name=="enp130s0f1" {return errors.New("the management network interface cannot move into a VRF")}
			for _,v:=range c.VRFs {if v.Name==item.Name {return errors.New("a VRF cannot be enslaved to another VRF")}}
		}
		for _, v := range c.VLANs {
			if v.Name == item.Name {
				return fmt.Errorf("use the VLAN enable control for %s", item.Name)
			}
		}
		if item.Disabled && item.Name == "enp130s0f1" {
			return errors.New("the management network interface enp130s0f1 cannot be disabled from the dashboard")
		}
	}
	return nil
}

// Up transitions precede dependent address/route additions; down transitions run
// last. Undo uses the observed administrative flag, not carrier/operstate.
func (e *Engine) interfaceSteps(c Config) (up, down []Step, err error) {
	items:=append([]InterfaceState{},c.Interfaces...)
	for _,old:=range e.Current.Interfaces {if old.VRF!="" {found:=false;for _,item:=range items {found=found||item.Name==old.Name};if !found {old.VRF="";items=append(items,old)}}}
	if len(items) == 0 {
		return
	}
	out, err := e.Run(cmd("ip", "-j", "-d", "link", "show"))
	if err != nil {
		return nil, nil, err
	}
	var links []runtimeLink
	if err = json.Unmarshal([]byte(out), &links); err != nil {
		return nil, nil, err
	}
	byName := map[string]runtimeLink{}
	byIndex := map[int]string{}
	for _, l := range links {
		byName[l.Name] = l
		byIndex[l.Index] = l.Name
	}
	protected := map[string]bool{"enp130s0f1": true}
 protected[managementAddress(c).Interface]=true
 protected[managementAddress(e.Current).Interface]=true
	out, err = e.Run(cmd("ip", "-j", "-4", "addr", "show"))
	if err != nil {
		return nil, nil, err
	}
	var addresses []struct {
		Name string `json:"ifname"`
		Info []struct {
			Local string `json:"local"`
		} `json:"addr_info"`
	}
	if err = json.Unmarshal([]byte(out), &addresses); err != nil {
		return nil, nil, err
	}
	for _, l := range addresses {
		for _, a := range l.Info {
			for _, ip := range protectedIPs {
				if a.Local == ip {
					protected[l.Name] = true
				}
			}
		}
	}
	// Protect parent links and bridges/bonds supporting a management address.
	for changed := true; changed; {
		changed = false
		for name := range protected {
			l := byName[name]
			for _, dependency := range []string{l.Parent, byIndex[l.ParentIndex], l.Master} {
				if dependency != "" && !protected[dependency] {
					protected[dependency] = true
					changed = true
				}
			}
		}
		for _, l := range links {
			if l.Master != "" && protected[l.Master] && !protected[l.Name] {
				protected[l.Name] = true
				changed = true
			}
		}
	}
	for _, item := range items {
		for _, v := range e.Current.VLANs {
			if v.Name == item.Name {
				return nil, nil, fmt.Errorf("use the VLAN enable control for %s", item.Name)
			}
		}
		l, exists := byName[item.Name]
		if !exists {
			return nil, nil, fmt.Errorf("network interface %s is not available", item.Name)
		}
		if item.Disabled && protected[item.Name] {
			return nil, nil, fmt.Errorf("network interface %s supports management access and cannot be disabled from the dashboard", item.Name)
		}
		oldVRF:="";for _,old:=range e.Current.Interfaces {if old.Name==item.Name {oldVRF=old.VRF}}
		if oldVRF!="" || item.VRF!="" {
			if l.Type!="ether" || (l.Info.Kind!=""&&l.Info.Kind!="dummy"&&l.Info.Kind!="veth") {return nil,nil,errors.New("direct VRF assignment requires an Ethernet interface; use VLAN settings for VLANs")}
			if l.Master!=oldVRF {return nil,nil,fmt.Errorf("network interface %s routing context drifted or belongs to another owner",item.Name)}
			if oldVRF!=item.VRF && protected[item.Name] {return nil,nil,errors.New("management interface cannot change routing context")}
			if oldVRF!=item.VRF {
				step,moveErr:=e.vlanVRFStep(VLAN{Name:item.Name,VRF:item.VRF},VLAN{Name:item.Name,VRF:oldVRF},true,c)
				if moveErr!=nil {return nil,nil,moveErr};if step!=nil {up=append(up,*step)}
			}
		}
		// Removing a VRF assignment leaves the observed administrative state alone.
		retained:=false;for _,saved:=range c.Interfaces {retained=retained||saved.Name==item.Name};if !retained {continue}
		wasUp := false
		for _, f := range l.Flags {
			if f == "UP" {
				wasUp = true
			}
		}
		if wasUp == !item.Disabled {
			continue
		}
		before, after := "down", "up"
		if item.Disabled {
			before, after = "up", "down"
		}
		step := Step{Description: "Set network interface " + item.Name + " " + after, Do: cmd("ip", "link", "set", "dev", item.Name, after), Undo: cmd("ip", "link", "set", "dev", item.Name, before)}
		if item.Disabled {
			down = append(down, step)
		} else {
			up = append(up, step)
		}
	}
	return
}
