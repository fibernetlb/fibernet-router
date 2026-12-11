package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDiagnosticValidation(t *testing.T) {
	for _, target := range []string{"127.0.0.1", "::1", "router.example", "router.example."} {
		if err := validatePing(pingRequest{Target: target, Count: 4}); err != nil {
			t.Fatal(target, err)
		}
	}
	for _, target := range []string{"-f", "1.1.1.1;reboot", "example.com\nfoo", "a..b", "a.-b"} {
		if validatePing(pingRequest{Target: target, Count: 4}) == nil {
			t.Fatal("unsafe ping target accepted", target)
		}
	}
	for _, req := range []torchRequest{{Interface: "eth0;id", Protocol: "all"}, {Interface: "eth0", Protocol: "all", Address: "1.2.3.4;id"}, {Interface: "eth0", Protocol: "all", Address: "192.0.2.1/24"}, {Interface: "eth0", Protocol: "all", Port: 65536}, {Interface: "eth0", Protocol: "icmp", Port: 80}} {
		if validateTorch(req) == nil {
			t.Fatal("invalid Torch filter accepted")
		}
	}
	out := &limitedOutput{limit: 8}
	_, _ = out.Write([]byte("123456789"))
	_, _ = out.Write([]byte("more"))
	if len(out.Bytes()) != 8 {
		t.Fatal("diagnostic output limit bypassed")
	}
}

func udpFrame(sourcePort uint16, tagged bool) []byte {
	offset := 14
	if tagged {
		offset += 4
	}
	p := make([]byte, offset+28)
	copy(p[:12], []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1})
	if tagged {
		binary.BigEndian.PutUint16(p[12:14], 0x8100)
		binary.BigEndian.PutUint16(p[14:16], 100)
		binary.BigEndian.PutUint16(p[16:18], 0x0800)
	} else {
		binary.BigEndian.PutUint16(p[12:14], 0x0800)
	}
	ip := p[offset:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 28)
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], []byte{192, 0, 2, 1})
	copy(ip[16:20], []byte{198, 51, 100, 1})
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i : i+2]))
	}
	for sum > 65535 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(ip[10:12], ^uint16(sum))
	binary.BigEndian.PutUint16(ip[20:22], sourcePort)
	binary.BigEndian.PutUint16(ip[22:24], 19001)
	binary.BigEndian.PutUint16(ip[24:26], 8)
	return p
}

func TestTorchPcapDecode(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		p := udpFrame(19002, tagged)
		key, ok := packetFlow(p)
		if !ok || key.source != "192.0.2.1" || key.destinationPort != 19001 {
			t.Fatal("packet parse failed", key)
		}
		var pcap bytes.Buffer
		header := make([]byte, 24)
		copy(header, []byte{0xd4, 0xc3, 0xb2, 0xa1})
		binary.LittleEndian.PutUint32(header[20:24], 1)
		pcap.Write(header)
		record := make([]byte, 16)
		binary.LittleEndian.PutUint32(record[8:12], uint32(len(p)))
		binary.LittleEndian.PutUint32(record[12:16], 1500)
		pcap.Write(record)
		pcap.Write(p)
		result, err := readCapture(&pcap)
		if err != nil || result.flows[key].RxBytes != 1500 || result.bytes != 1500 || result.packets != 1 {
			t.Fatal("original wire length lost", err)
		}
		// Every truncated packet must be safe to parse.
		for n := 0; n < len(p); n++ {
			packetFlow(p[:n])
		}
	}
	if _, err := readCapture(strings.NewReader("broken")); err == nil {
		t.Fatal("bad pcap accepted")
	}
	var capped bytes.Buffer
	header := make([]byte, 24)
	copy(header, []byte{0xd4, 0xc3, 0xb2, 0xa1})
	binary.LittleEndian.PutUint32(header[20:24], 1)
	capped.Write(header)
	packet := udpFrame(19002, false)
	record := make([]byte, 16)
	binary.LittleEndian.PutUint32(record[8:12], uint32(len(packet)))
	binary.LittleEndian.PutUint32(record[12:16], uint32(len(packet)))
	for i := 0; i < torchPacketLimit+1; i++ {
		capped.Write(record)
		capped.Write(packet)
	}
	result, err := readCapture(&capped)
	if err != nil || !result.limited || result.packets != torchPacketLimit || capped.Len() == 0 {
		t.Fatal("packet processing cap failed", err)
	}
}

func TestDiagnosticHTTPAccess(t *testing.T) {
	s := &Server{Engine: &Engine{}, session: "fixture"}
	for _, path := range []string{"/api/tools/ping", "/api/tools/torch", "/api/tools/bgp"} {
		r := httptest.NewRequest("POST", "http://localhost:9080"+path, strings.NewReader("{}"))
		w := httptest.NewRecorder()
		s.handler(w, r)
		if w.Code != 401 {
			t.Fatal("diagnostic bypassed login", path, w.Code)
		}
	}
	s.Diagnostics.torch.Lock()
	defer s.Diagnostics.torch.Unlock()
	r := httptest.NewRequest("POST", "http://localhost:9080/api/tools/torch", strings.NewReader(`{"interface":"eth0","protocol":"all"}`))
	r.AddCookie(&http.Cookie{Name: "natdeck_session", Value: "fixture"})
	w := httptest.NewRecorder()
	s.handler(w, r)
	if w.Code != 429 {
		t.Fatal("capture concurrency gate failed", w.Code, w.Body.String())
	}
}

func TestKernelDiagnosticPingAndTorch(t *testing.T) {
	_ = kernelEngine(t)
	ping, err := runPing(context.Background(), pingRequest{Target: "127.0.0.1", Interface: "lo", Count: 2})
	if err != nil || ping["success"] != true {
		t.Fatal("loopback ping failed", err, ping)
	}
	mustRun(t, cmd("ip", "link", "add", "probe0", "type", "veth", "peer", "name", "probe1"))
	for _, name := range []string{"probe0", "probe1"} {
		mustRun(t, cmd("ip", "link", "set", name, "up"))
	}
	result := make(chan map[string]any, 1)
	errs := make(chan error, 1)
	go func() {
		config:=Config{SourceNATRules:[]SourceNATRule{{Name:"Probe NAT",Source:"192.0.2.0/24",PublicIP:"95.214.212.100",Ingress:"probe1",Egress:[]string{"probe0"}}}}
  request,resolveErr:=resolveTorchNAT(config,torchRequest{Interface:"probe0",Protocol:"udp",Address:"95.214.212.100",Port:19001,IncludeNAT:true})
  if resolveErr!=nil {errs<-resolveErr;result<-nil;return}
  sample, err := runTorch(context.Background(),request)
		result <- sample
		errs <- err
	}()
	time.Sleep(450 * time.Millisecond)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0x0300)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	send := func(name string, sourcePort uint16, tagged bool) {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err = syscall.Sendto(fd, udpFrame(sourcePort, tagged), 0, &syscall.SockaddrLinklayer{Ifindex: iface.Index, Protocol: 0x0300}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 15; i++ {
		send("probe0", 19002, false)
		send("probe1", 19002, false)
		send("probe0", 19003, true)
	}
	sample := <-result
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
	rows := sample["flows"].([]*torchFlow)
	var both, outOnly bool
	for _, row := range rows {
		if row.SourcePort == 19002 {
			both = row.RxBytes > 0 && row.TxBytes > 0
		}
		if row.SourcePort == 19003 {
			outOnly = row.TxBytes > 0 && row.RxBytes == 0
		}
	}
 var rxBytes,txBytes uint64
 for _,row:=range rows {rxBytes+=row.RxBytes;txBytes+=row.TxBytes}
 seconds:=sample["seconds"].(float64)
 if sample["matchedRxMbps"].(float64)!=float64(rxBytes)*8/seconds/1e6||sample["matchedTxMbps"].(float64)!=float64(txBytes)*8/seconds/1e6 {t.Fatal("matched rates do not reconcile with captured wire bytes",sample)}
 if len(sample["captureAddresses"].([]string))!=2||sample["interfaceRole"]!="internet" {t.Fatal("NAT alias or direction metadata missing",sample)}
	if !both || !outOnly {
		t.Fatalf("RX/TX or tagged flow accounting failed: %+v", sample)
	}
	if sample["limited"].(bool) {
		t.Fatal("low-rate test incorrectly marked limited")
	}
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan error, 1)
	go func() { _, err := runTorch(ctx, torchRequest{Interface: "probe0", Protocol: "all"}); finished <- err }()
	time.Sleep(300 * time.Millisecond)
	cancel()
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("cancelled capture succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("capture did not stop on request cancellation")
	}
}
