package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

type conntrackCounters struct {
	Drops        uint64 `json:"drops"`
	EarlyDrops   uint64 `json:"earlyDrops"`
	InsertFailed uint64 `json:"insertFailed"`
	ChainTooLong uint64 `json:"chainTooLong"`
}

func decodeConntrackCounters(raw []byte) (conntrackCounters, error) {
	var out conntrackCounters
	if len(raw) < 4 {
		return out, errors.New("truncated conntrack statistics")
	}
	attrs, err := natAttrs(raw[4:])
	if err != nil {
		return out, err
	}
	for id, target := range map[uint16]*uint64{9: &out.InsertFailed, 10: &out.Drops, 11: &out.EarlyDrops, 15: &out.ChainTooLong} {
		value := attrs[id]
		if len(value) != 4 {
			return out, fmt.Errorf("missing conntrack statistic %d", id)
		}
		*target = uint64(binary.BigEndian.Uint32(value))
	}
	return out, nil
}

// This reads small per-CPU counters. It never enumerates or deletes flows and
// does not subscribe to per-connection events.
func readConntrackCounters(ctx context.Context) (conntrackCounters, error) {
	var out conntrackCounters
	s, err := openNATConntrack(ctx)
	if err != nil {
		return out, err
	}
	defer s.close()
	if err = s.request(260, 0x301, nil); err != nil {
		return out, err
	}
	cpus := 0
	for {
		messages, err := s.receive()
		if err != nil {
			return out, err
		}
		for _, m := range messages {
			if m.Header.Flags&0x10 != 0 {
				return out, errors.New("conntrack counter read interrupted")
			}
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				if len(m.Data) >= 4 && int32(binary.NativeEndian.Uint32(m.Data)) != 0 {
					return out, errors.New("conntrack counter read failed")
				}
				if cpus == 0 {
					return out, errors.New("conntrack counters unavailable")
				}
				return out, nil
			case syscall.NLMSG_ERROR:
				if err = natNetlinkError(m); err != nil {
					return out, err
				}
			case 260:
				cpus++
				if cpus > 4096 {
					return out, errors.New("too many conntrack CPU records")
				}
				row, err := decodeConntrackCounters(m.Data)
				if err != nil {
					return out, err
				}
				out.Drops += row.Drops
				out.EarlyDrops += row.EarlyDrops
				out.InsertFailed += row.InsertFailed
				out.ChainTooLong += row.ChainTooLong
			default:
				return out, errors.New("unexpected conntrack counter message")
			}
		}
	}
}
