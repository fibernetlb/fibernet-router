package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func mikroPCAP(frames ...[]byte) *bytes.Buffer {
	var b bytes.Buffer
	h := make([]byte, 24)
	copy(h, []byte{0xd4, 0xc3, 0xb2, 0xa1})
	binary.LittleEndian.PutUint16(h[4:6], 2)
	binary.LittleEndian.PutUint16(h[6:8], 4)
	binary.LittleEndian.PutUint32(h[16:20], 128)
	binary.LittleEndian.PutUint32(h[20:24], 1)
	b.Write(h)
	for _, frame := range frames {
		record := make([]byte, 16)
		binary.LittleEndian.PutUint32(record[8:12], uint32(len(frame)))
		binary.LittleEndian.PutUint32(record[12:16], 1500)
		b.Write(record)
		b.Write(frame)
	}
	return &b
}
func reverseTorchFrame(input []byte) []byte {
	p := append([]byte(nil), input...)
	copy(p[:6], input[6:12])
	copy(p[6:12], input[:6])
	offset := 14
	kind := binary.BigEndian.Uint16(p[12:14])
	for kind == 0x8100 || kind == 0x88a8 {
		kind = binary.BigEndian.Uint16(p[offset+2 : offset+4])
		offset += 4
	}
	if kind == 0x0800 {
		copy(p[offset+12:offset+16], input[offset+16:offset+20])
		copy(p[offset+16:offset+20], input[offset+12:offset+16])
		copy(p[offset+20:offset+22], input[offset+22:offset+24])
		copy(p[offset+22:offset+24], input[offset+20:offset+22])
	}
	return p
}
func mikroRequest(t *testing.T, r torchRequest) torchRequest {
	t.Helper()
	r.MikroTik = true
	if r.Interface == "" {
		r.Interface = "probe0"
	}
	if r.Protocol == "" {
		r.Protocol = "all"
	}
	prepared, err := prepareTorchMikroTik(r)
	if err != nil {
		t.Fatal(err)
	}
	return prepared
}
func TestMikroTikBidirectionalGrouping(t *testing.T) {
	r := mikroRequest(t, torchRequest{SourceAddress: "192.0.2.1", DestinationAddress: "198.51.100.1", Protocol: "udp", Ports: "53,19000-19010", SourcePorts: "19002", DestinationPorts: "19001"})
	in, err := readTorchMikroTikCapture(mikroPCAP(udpFrame(19002, false)), r, "in")
	if err != nil {
		t.Fatal(err)
	}
	out, err := readTorchMikroTikCapture(mikroPCAP(reverseTorchFrame(udpFrame(19002, false))), r, "out")
	if err != nil {
		t.Fatal(err)
	}
	if len(in.flows) != 1 || len(out.flows) != 1 || in.bytes != 1500 || out.bytes != 1500 {
		t.Fatal("matching packets lost", in, out)
	}
	for key, row := range in.flows {
		other := out.flows[key]
		if other == nil || row.ID != other.ID || row.Source != "192.0.2.1" || row.Destination != "198.51.100.1" || row.SourcePort != 19002 || other.SourcePort != 19002 {
			t.Fatal("reverse packet did not share far-side flow", row, other)
		}
	}
	if !strings.Contains(torchMikroTikFilter(r, "out"), "dst host 192.0.2.1") || !strings.Contains(torchMikroTikFilter(r, "out"), "dst port 19002") {
		t.Fatal("outbound BPF orientation incorrect")
	}
	wrong, err := readTorchMikroTikCapture(mikroPCAP(udpFrame(19003, false)), r, "in")
	if err != nil || wrong.bytes != 0 || len(wrong.flows) != 0 {
		t.Fatal("wrong source port counted", wrong, err)
	}
}
func TestMikroTikCollectDSCPAndVLAN(t *testing.T) {
	frame := udpFrame(19002, true)
	frame[19] = 46 << 2
	r := mikroRequest(t, torchRequest{VLANID: intPointer(100), DSCP: intPointer(46), Protocol: "udp"})
	captured, err := readTorchMikroTikCapture(mikroPCAP(frame, udpFrame(19002, false)), r, "in")
	if err != nil || len(captured.flows) != 1 || captured.bytes != 1500 {
		t.Fatal(captured, err)
	}
	for _, row := range captured.flows {
		if row.VLANID == nil || *row.VLANID != 100 || row.DSCP == nil || *row.DSCP != 46 {
			t.Fatal(row)
		}
	}
	first, _ := torchPacketDetails(udpFrame(19002, false))
	second, _ := torchPacketDetails(udpFrame(19003, false))
	second.key.source = "192.0.2.2"
	r = mikroRequest(t, torchRequest{Collect: []string{"destination"}})
	k1, f1 := torchGroup(first, r)
	k2, _ := torchGroup(second, r)
	if k1 != k2 || f1.Source != "" || f1.Protocol != "" || f1.SourcePort != 0 {
		t.Fatal("unchecked fields still split flows")
	}
}
func intPointer(n int) *int { return &n }
func TestMikroTikIPv6AndARP(t *testing.T) {
	p := make([]byte, 14+40+8+8)
	binary.BigEndian.PutUint16(p[12:14], 0x86dd)
	ip := p[14:]
	ip[0] = 0x6b
	ip[1] = 0x80
	ip[6] = 0
	ip[7] = 64
	binary.BigEndian.PutUint16(ip[4:6], 16)
	src := netip.MustParseAddr("2001:db8::1").As16()
	dst := netip.MustParseAddr("2001:db8::2").As16()
	copy(ip[8:24], src[:])
	copy(ip[24:40], dst[:])
	ip[40] = 17
	ip[41] = 0
	binary.BigEndian.PutUint16(ip[48:50], 19002)
	binary.BigEndian.PutUint16(ip[50:52], 19001)
	r := mikroRequest(t, torchRequest{SourceAddress6: "2001:db8::/32", Protocol: "udp", Ports: "19001", DSCP: intPointer(46)})
	captured, err := readTorchMikroTikCapture(mikroPCAP(p), r, "in")
	if err != nil || len(captured.flows) != 1 {
		t.Fatal("IPv6 extension-header UDP lost", captured, err)
	}
	arp := make([]byte, 42)
	binary.BigEndian.PutUint16(arp[12:14], 0x0806)
	a := arp[14:]
	binary.BigEndian.PutUint16(a[:2], 1)
	binary.BigEndian.PutUint16(a[2:4], 0x0800)
	a[4] = 6
	a[5] = 4
	copy(a[14:18], []byte{192, 0, 2, 1})
	copy(a[24:28], []byte{192, 0, 2, 2})
	r = mikroRequest(t, torchRequest{MACProtocol: "arp", Ports: "443"})
	captured, err = readTorchMikroTikCapture(mikroPCAP(arp), r, "in")
	if err != nil || len(captured.flows) != 1 {
		t.Fatal("non-port protocol incorrectly dropped by port filter", captured, err)
	}
	for _, row := range captured.flows {
		if row.MACProtocol != "arp" || row.DSCP != nil {
			t.Fatal(row)
		}
	}
}
func TestMikroTikFilterValidation(t *testing.T) {
	for _, r := range []torchRequest{{Ports: "443;reboot"}, {Ports: "65536"}, {Ports: "10-2"}, {SourcePorts: "--1"}, {DestinationPorts: "1::2"}, {MACAddress: "bad"}, {VLANID: intPointer(4096)}, {DSCP: intPointer(64)}, {SourceAddress: "192.0.2.1/24"}, {SourceAddress6: "192.0.2.0/24"}, {Protocol: "999"}, {Protocol: "tcp;id"}, {SampleSeconds: 3}, {MaxRows: 999999}, {Collect: []string{"cpu"}}} {
		r.MikroTik = true
		r.Interface = "probe0"
		if r.Protocol == "" {
			r.Protocol = "all"
		}
		if validateTorch(r) == nil {
			t.Fatalf("invalid request accepted: %+v", r)
		}
	}
}
func TestMikroTikBPFCapturedFrames(t *testing.T) {
	if _, err := exec.LookPath("tcpdump"); err != nil {
		t.Skip("tcpdump unavailable")
	}
	r := mikroRequest(t, torchRequest{SourceAddress: "192.0.2.1", DestinationAddress: "198.51.100.1", Protocol: "udp", SourcePorts: "19002", DestinationPorts: "19001"})
	file := filepath.Join(t.TempDir(), "packets.pcap")
	if err := os.WriteFile(file, mikroPCAP(udpFrame(19002, false), udpFrame(19002, true)).Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	filter := torchMikroTikFilter(r, "in")
	out, err := exec.Command("tcpdump", "-nn", "-r", file, filter).CombinedOutput()
	if err != nil || strings.Count(string(out), "192.0.2.1.19002") != 2 {
		t.Fatalf("combined filter rejected valid frames: %s\n%s\n%v", filter, out, err)
	}
	tagged := udpFrame(19002, true)
	tagged[19] = 46 << 2
	qinq := append([]byte(nil), tagged[:18]...)
	binary.BigEndian.PutUint16(qinq[12:14], 0x88a8)
	binary.BigEndian.PutUint16(qinq[16:18], 0x8100)
	qinq = append(qinq, 0, 200, 8, 0)
	qinq = append(qinq, tagged[18:]...)
	r = mikroRequest(t, torchRequest{Protocol: "udp", VLANID: intPointer(100), DSCP: intPointer(46), MACAddress: "02:00:00:00:00:01"})
	if err = os.WriteFile(file, mikroPCAP(tagged, qinq, udpFrame(19002, false), udpFrame(19002, true)).Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	filter = torchMikroTikFilter(r, "in")
	out, err = exec.Command("tcpdump", "-nn", "-r", file, filter).CombinedOutput()
	if err != nil || strings.Count(string(out), "192.0.2.1.19002") != 2 {
		t.Fatalf("VLAN/DSCP/MAC filter rejected valid frames: %s\n%s\n%v", filter, out, err)
	}
}
func TestKernelMikroTikTorchFlows(t *testing.T) {
	_ = kernelEngine(t)
	mustRun(t, cmd("ip", "link", "add", "probe0", "type", "veth", "peer", "name", "probe1"))
	for _, name := range []string{"probe0", "probe1"} {
		mustRun(t, cmd("ip", "link", "set", name, "up"))
	}
	request := mikroRequest(t, torchRequest{Protocol: "udp", SourcePorts: "19002", DestinationPorts: "19001", SampleSeconds: 1})
 config:=Config{SourceNATRules:[]SourceNATRule{{Name:"Scoped capture",Ingress:"probe0",Sources:[]string{"0.0.0.0/0"},Destinations:[]string{"198.51.100.0/24"},ASNMatch:ASNMatch{SourceExcludedSubnets:[]string{"192.0.2.2/32"},DestinationExcludedSubnets:[]string{"198.51.100.2/32"}}}}}
 request.Scope=&torchScopeRequest{Kind:"source-nat",Name:"Scoped capture"};var scopeErr error;request,scopeErr=resolveTorchScope(config,request);if scopeErr!=nil{t.Fatal(scopeErr)}
	result := make(chan map[string]any, 1)
	errs := make(chan error, 1)
	go func() { sample, err := runTorch(context.Background(), request); result <- sample; errs <- err }()
	time.Sleep(600 * time.Millisecond)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0x0300)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	send := func(name string, frame []byte) {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err = syscall.Sendto(fd, frame, 0, &syscall.SockaddrLinklayer{Ifindex: iface.Index, Protocol: 0x0300}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 10; i++ {
  for _,offset:=range []int{29,33}{bad:=udpFrame(19002,false);bad[offset]=2;send("probe1",bad);send("probe0",reverseTorchFrame(bad))}

		for _, tagged := range []bool{false, true} {
			frame := udpFrame(19002, tagged)
			send("probe1", frame)
			send("probe0", reverseTorchFrame(frame))
		}
	}
	sample := <-result
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
	rows := sample["flows"].([]*torchFlow)
	if len(rows) != 2 {
		t.Fatalf("expected one bidirectional row per VLAN value: %+v", sample)
	}
	var rxPackets, txPackets uint64
	var rxRate, txRate float64
	for _, row := range rows {
		if row.Source != "192.0.2.1" || row.SourcePort != 19002 || row.RxPackets != 10 || row.TxPackets != 10 || row.RxPPS <= 0 || row.TxPPS <= 0 {
			t.Fatalf("incorrect bidirectional counters: %+v", row)
		}
		rxPackets += row.RxPackets
		txPackets += row.TxPackets
		rxRate += row.RxMbps
		txRate += row.TxMbps
	}
	seconds := sample["seconds"].(float64)
	if rxPackets != 20 || txPackets != 20 || math.Abs(rxRate-sample["matchedRxMbps"].(float64)) > 1e-9 || math.Abs(txRate-sample["matchedTxMbps"].(float64)) > 1e-9 || float64(rxPackets)/seconds != sample["matchedRxPPS"].(float64) {
		t.Fatal("totals did not reconcile", sample)
	}
}
