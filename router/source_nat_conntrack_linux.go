package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

type natConntrackSocket struct {
	fd     int
	seq    uint32
	ctx    context.Context
	buffer []byte
}

func openNATConntrack(ctx context.Context) (*natConntrackSocket, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 12)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*natConntrackSocket, error) { syscall.Close(fd); return nil, err }
	if err = syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fail(err)
	}
	if err = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 250000}); err != nil {
		return fail(err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
	return &natConntrackSocket{fd: fd, ctx: ctx, buffer: make([]byte, 512<<10)}, nil
}
func (s *natConntrackSocket) close() { syscall.Close(s.fd) }
func natAttr(kind uint16, data []byte) []byte {
	out := make([]byte, (len(data)+7)&^3)
	binary.NativeEndian.PutUint16(out, uint16(4+len(data)))
	binary.NativeEndian.PutUint16(out[2:], kind)
	copy(out[4:], data)
	return out
}
func natAttrs(raw []byte) (map[uint16][]byte, error) {
	out := map[uint16][]byte{}
	for len(raw) > 0 {
		if len(raw) < 4 {
			return nil, errors.New("truncated conntrack attribute")
		}
		n := int(binary.NativeEndian.Uint16(raw))
		aligned := (n + 3) &^ 3
		if n < 4 || n > len(raw) || aligned > len(raw) {
			return nil, errors.New("invalid conntrack attribute length")
		}
		kind := binary.NativeEndian.Uint16(raw[2:]) & 0x3fff
		if _, ok := out[kind]; ok {
			return nil, errors.New("duplicate conntrack attribute")
		}
		out[kind] = raw[4:n]
		raw = raw[aligned:]
	}
	return out, nil
}
func decodeNATConntrack(raw []byte) (f natCleanupFlow, eligible bool, err error) {
	if len(raw) < 4 {
		return f, false, errors.New("truncated conntrack header")
	}
	if raw[0] != syscall.AF_INET {
		return f, false, nil
	}
	a, err := natAttrs(raw[4:])
	if err != nil {
		return f, false, err
	}
	if z := a[18]; len(z) > 0 {
		if len(z) != 2 {
			return f, false, errors.New("invalid conntrack zone")
		}
		if binary.BigEndian.Uint16(z) != 0 {
			return f, false, nil
		}
	}
	if len(a[3]) != 4 || binary.BigEndian.Uint32(a[3])&16 == 0 {
		return f, false, nil
	}
	if len(a[12]) != 4 {
		return f, false, nil
	} // Never delete without a kernel connection ID.
	orig, err := natAttrs(a[1])
	if err != nil {
		return f, false, err
	}
	reply, err := natAttrs(a[2])
	if err != nil {
		return f, false, err
	}
	ip, err := natAttrs(orig[1])
	if err != nil {
		return f, false, err
	}
	rip, err := natAttrs(reply[1])
	if err != nil {
		return f, false, err
	}
	proto, err := natAttrs(orig[2])
	if err != nil {
		return f, false, err
	}
	if len(ip[1]) != 4 || len(ip[2]) != 4 || len(rip[2]) != 4 || len(proto[1]) != 1 {
		return f, false, errors.New("incomplete IPv4 conntrack tuple")
	}
	// Tuple-specific zones must also be the default zone.
	for _, t := range []map[uint16][]byte{orig, reply} {
		if z := t[3]; len(z) > 0 {
			if len(z) != 2 {
				return f, false, errors.New("invalid tuple zone")
			}
			if binary.BigEndian.Uint16(z) != 0 {
				return f, false, nil
			}
		}
	}
	f.Source = binary.BigEndian.Uint32(ip[1])
	f.Destination = binary.BigEndian.Uint32(ip[2])
	f.Public = binary.BigEndian.Uint32(rip[2])
	f.Protocol = proto[1][0]
	if f.Protocol == 6 || f.Protocol == 17 || f.Protocol == 132 {
		if len(proto[2]) != 2 || len(proto[3]) != 2 {
			return f, false, errors.New("missing conntrack ports")
		}
		f.SourcePort = binary.BigEndian.Uint16(proto[2])
		f.DestinationPort = binary.BigEndian.Uint16(proto[3])
	}
	f.Tuple = append([]byte(nil), a[1]...)
	f.ID = append([]byte(nil), a[12]...)
	return f, f.Public != f.Source, nil
}
func (s *natConntrackSocket) request(kind, flags uint16, attrs []byte) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	s.seq++
	raw := make([]byte, 20+len(attrs))
	binary.NativeEndian.PutUint32(raw, uint32(len(raw)))
	binary.NativeEndian.PutUint16(raw[4:], kind)
	binary.NativeEndian.PutUint16(raw[6:], flags)
	binary.NativeEndian.PutUint32(raw[8:], s.seq)
	raw[16] = syscall.AF_INET
	copy(raw[20:], attrs)
	return syscall.Sendto(s.fd, raw, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
}
func (s *natConntrackSocket) receive() ([]syscall.NetlinkMessage, error) {
	raw := s.buffer
	for {
		if err := s.ctx.Err(); err != nil {
			return nil, err
		}
		n, _, flags, from, err := syscall.Recvmsg(s.fd, raw, nil, 0)
		if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if flags&syscall.MSG_TRUNC != 0 {
			return nil, errors.New("truncated conntrack response")
		}
		sender, ok := from.(*syscall.SockaddrNetlink)
		if !ok || sender.Pid != 0 {
			return nil, errors.New("unexpected conntrack sender")
		}
		messages, err := syscall.ParseNetlinkMessage(raw[:n])
		if err != nil {
			return nil, err
		}
		for _, m := range messages {
			if m.Header.Seq != s.seq {
				return nil, errors.New("unexpected conntrack sequence")
			}
		}
		return messages, nil
	}
}
func natNetlinkError(m syscall.NetlinkMessage) error {
	if len(m.Data) < 4 {
		return errors.New("truncated conntrack error")
	}
	code := int32(binary.NativeEndian.Uint32(m.Data))
	if code == 0 {
		return nil
	}
	return syscall.Errno(-code)
}
func natCleanupDumpFilter() []byte {
	// Match the same source-NAT status bit and default zone required by the
	// decoder. Exclude unrelated routed connections before the bounded dump.
	status := make([]byte, 4)
	binary.BigEndian.PutUint32(status, 16)
	return append(natAttr(3, status), natAttr(18, []byte{0, 0})...)
}
func (s *natConntrackSocket) dump() ([]natCleanupFlow, error) {
	if err := s.request(257, 0x301, natCleanupDumpFilter()); err != nil {
		return nil, err
	}
	flows := []natCleanupFlow{}
	count := 0
	for {
		messages, err := s.receive()
		if err != nil {
			return nil, err
		}
		for _, m := range messages {
			if m.Header.Flags&0x10 != 0 {
				return nil, errors.New("conntrack dump interrupted; no connections reset")
			}
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				if len(m.Data) >= 4 && int32(binary.NativeEndian.Uint32(m.Data)) != 0 {
					return nil, errors.New("conntrack dump failed")
				}
				return flows, nil
			case syscall.NLMSG_ERROR:
				if err := natNetlinkError(m); err != nil {
					return nil, err
				}
			case 256:
				count++
				if count > 500000 {
					return nil, errors.New("conntrack dump exceeds safe scan limit; no connections reset")
				}
				f, eligible, err := decodeNATConntrack(m.Data)
				if err != nil {
					return nil, err
				}
				if eligible {
					flows = append(flows, f)
				}
			default:
				return nil, fmt.Errorf("unexpected conntrack message %d", m.Header.Type)
			}
		}
	}
}
func (s *natConntrackSocket) remove(f natCleanupFlow) (bool, error) {
	if len(f.Tuple) == 0 || len(f.ID) != 4 {
		return false, errors.New("refuse deletion without original tuple and connection ID")
	}
	attrs := append(natAttr(0x8001, f.Tuple), natAttr(12, f.ID)...)
	if err := s.request(258, 5, attrs); err != nil {
		return false, err
	}
	for {
		messages, err := s.receive()
		if err != nil {
			return false, err
		}
		for _, m := range messages {
			if m.Header.Type != syscall.NLMSG_ERROR {
				return false, errors.New("unexpected conntrack delete response")
			}
			err := natNetlinkError(m)
			if errors.Is(err, syscall.ENOENT) {
				return false, nil
			}
			return err == nil, err
		}
	}
}
