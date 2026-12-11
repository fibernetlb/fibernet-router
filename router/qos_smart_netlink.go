package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"syscall"
)

// Only NFT_MSG_GETTABLE / NFT_MSG_GETRULE are permitted. No set elements,
// conntrack records, subscriptions, reset requests or mutation messages.
func smartNFTRequest(s *natConntrackSocket, kind uint16, attrs []byte, dump bool) error {
	if kind != 0xa01 && kind != 0xa07 {
		return errors.New("QoS counter request must be read-only")
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	s.seq++
	raw := make([]byte, 20+len(attrs))
	binary.NativeEndian.PutUint32(raw, uint32(len(raw)))
	binary.NativeEndian.PutUint16(raw[4:], kind)
	flags := uint16(1)
	if dump {
		flags = 0x301
	}
	binary.NativeEndian.PutUint16(raw[6:], flags)
	binary.NativeEndian.PutUint32(raw[8:], s.seq)
	raw[16] = 1
	copy(raw[20:], attrs)
	return syscall.Sendto(s.fd, raw, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
}
func nftString(value []byte) string { return strings.TrimRight(string(value), "\x00") }
func smartNFTComment(raw []byte) (string, error) {
	for len(raw) > 0 {
		if len(raw) < 2 || int(raw[1])+2 > len(raw) {
			return "", errors.New("invalid QoS comment metadata")
		}
		kind, size := raw[0], int(raw[1])
		if kind == 0 {
			return nftString(raw[2 : 2+size]), nil
		}
		raw = raw[2+size:]
	}
	return "", errors.New("QoS owner/rule comment missing")
}
func smartNFTTable(s *natConntrackSocket) (uint64, error) {
	if err := smartNFTRequest(s, 0xa01, natAttr(1, []byte(smartTable+"\x00")), false); err != nil {
		return 0, err
	}
	for {
		messages, err := s.receive()
		if err != nil {
			return 0, err
		}
		for _, m := range messages {
			if m.Header.Type == syscall.NLMSG_ERROR {
				if err := natNetlinkError(m); err != nil {
					return 0, err
				}
				continue
			}
			if m.Header.Type != 0xa00 || len(m.Data) < 4 || m.Data[0] != 1 {
				return 0, errors.New("unexpected QoS table metadata")
			}
			a, err := natAttrs(m.Data[4:])
			if err != nil {
				return 0, err
			}
			comment, err := smartNFTComment(a[6])
			if err != nil || comment != smartOwner || nftString(a[1]) != smartTable || len(a[4]) != 8 {
				return 0, errors.New("QoS table ownership differs")
			}
			return binary.BigEndian.Uint64(a[4]), nil
		}
	}
}
func decodeSmartNFTRule(raw []byte, generation uint64, chainNames ...string) (smartCounter, string, error) {
	chainName := "classify"
	if len(chainNames) > 0 {
		chainName = chainNames[0]
	}
	var c smartCounter
	if len(raw) < 4 || raw[0] != 1 {
		return c, "", errors.New("invalid QoS rule family")
	}
	a, err := natAttrs(raw[4:])
	if err != nil {
		return c, "", err
	}
	if nftString(a[1]) != smartTable || nftString(a[2]) != chainName || len(a[3]) != 8 {
		return c, "", errors.New("unexpected QoS classifier rule")
	}
	comment, err := smartNFTComment(a[7])
	if err != nil {
		return c, "", err
	}
	signature := append([]byte(fmt.Sprint(generation)), a[3]...)
	list := a[4]
	found := false
	for len(list) > 0 {
		if len(list) < 4 {
			return c, "", errors.New("truncated QoS expression")
		}
		n := int(binary.NativeEndian.Uint16(list))
		aligned := (n + 3) &^ 3
		if n < 4 || aligned > len(list) {
			return c, "", errors.New("invalid QoS expression length")
		}
		expr, err := natAttrs(list[4:n])
		if err != nil {
			return c, "", err
		}
		if nftString(expr[1]) == "counter" {
			if found {
				return c, "", errors.New("duplicate QoS counter")
			}
			value, err := natAttrs(expr[2])
			if err != nil || len(value[1]) != 8 || len(value[2]) != 8 {
				return c, "", errors.New("invalid QoS counter values")
			}
			c.Bytes = binary.BigEndian.Uint64(value[1])
			c.Packets = binary.BigEndian.Uint64(value[2])
			found = true
		} else {
			signature = append(signature, list[:aligned]...)
		}
		list = list[aligned:]
	}
	if !found {
		return c, "", errors.New("QoS counter missing")
	}
	sum := sha256.Sum256(signature)
	c.Generation = int(binary.BigEndian.Uint64(sum[:8]) & 0x7fffffffffffffff)
	return c, comment, nil
}
func readSmartNFTCounters(ctx context.Context, p SmartQoSConfig) ([]smartCounter, error) {
	s, err := openNATConntrack(ctx)
	if err != nil {
		return nil, err
	}
	defer s.close()
	generation, err := smartNFTTable(s)
	if err != nil {
		return nil, err
	}
	expected := []string{}
	for _, i := range smartRuleOrder(p) {
		if !p.Rules[i].Disabled {
			expected = append(expected, p.Rules[i].Name)
		}
	}
	expected = append(expected, "Other OGERO downloads")
	attrs := append(natAttr(1, []byte(smartTable+"\x00")), natAttr(2, []byte(smartProfileChain(p)+"\x00"))...)
	if err = smartNFTRequest(s, 0xa07, attrs, true); err != nil {
		return nil, err
	}
	rows := []smartCounter{}
	total := 0
	for {
		messages, err := s.receive()
		if err != nil {
			return nil, err
		}
		for _, m := range messages {
			total += len(m.Data)
			if total > 8<<20 || m.Header.Flags&0x10 != 0 {
				return nil, errors.New("QoS counter snapshot interrupted or too large")
			}
			switch m.Header.Type {
			case syscall.NLMSG_ERROR:
				if err := natNetlinkError(m); err != nil {
					return nil, err
				}
			case syscall.NLMSG_DONE:
				if len(m.Data) >= 4 && int32(binary.NativeEndian.Uint32(m.Data)) != 0 {
					return nil, errors.New("QoS counter dump failed")
				}
				if len(rows) != len(expected) {
					return nil, errors.New("QoS rule count differs from saved settings")
				}
				after, err := smartNFTTable(s)
				if err != nil || after != generation {
					return nil, errors.New("QoS changed during counter sampling")
				}
				ordered := make([]smartCounter, len(rows))
				position := 0
				enabled := map[int]int{}
				savedPos := 0
				for i, r := range p.Rules {
					if !r.Disabled {
						enabled[i] = savedPos
						savedPos++
					}
				}
				for _, i := range smartRuleOrder(p) {
					if !p.Rules[i].Disabled {
						ordered[enabled[i]] = rows[position]
						position++
					}
				}
				ordered[len(ordered)-1] = rows[len(rows)-1]
				return ordered, nil
			case 0xa06:
				c, name, err := decodeSmartNFTRule(m.Data, generation, smartProfileChain(p))
				if err != nil {
					return nil, err
				}
				if len(rows) >= len(expected) || name != expected[len(rows)] {
					return nil, errors.New("QoS rules differ from saved settings")
				}
				rows = append(rows, c)
			default:
				return nil, errors.New("unexpected QoS counter message")
			}
		}
	}
}
