package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKernelSmartWireOSProviderTracking(t *testing.T) {
	e := kernelEngine(t)
	mustRun(t, cmd("ip", "link", "set", "eth0", "name", "lan0"))
	for i := 0; i < 2; i++ {
		wan, peer := fmt.Sprint("wan", i), fmt.Sprint("peer", i)
		mustRun(t, cmd("ip", "link", "add", wan, "type", "veth", "peer", "name", peer))
		mustRun(t, cmd("ip", "link", "set", wan, "up"))
		mustRun(t, cmd("ip", "link", "set", peer, "up"))
	}
	mustRun(t, cmd("ip", "link", "add", "wire0", "type", "dummy"))
	mustRun(t, cmd("ip", "link", "set", "wire0", "up"))
	s := &Server{Engine: e}
	p := smartFixture()
	p.WireOSReturns = []string{"wire0"}
	off := p
	off.Enabled = false
	if err := s.configureSmartQoS(p, off); err != nil {
		t.Fatal(err)
	}
	s.saveSmartProfile(p)
	q := p
	q.ProfileID = 1
	q.Name = "Second"
	q.Provider = "wan1"
	offQ := q
	offQ.Enabled = false
	saveTelemetryJSON(filepath.Join(e.Dir, "qos-smart-profiles.json"), []SmartQoSConfig{offQ})
	if err := s.configureSmartQoS(q, offQ); err != nil {
		t.Fatal(err)
	}
	mustRun(t, Command{Args: []string{"nft", "-f", "-"}, Input: `table inet test_smart_mark { chain ingress { type filter hook prerouting priority -99; policy accept; iifname { "wan0", "wan1" } meta mark set 0x50425201; }
}
`})
	send := func(i int) {
		t.Helper()
		wan, peer := fmt.Sprint("wan", i), fmt.Sprint("peer", i)
		getMAC := func(dev string) string {
			var rows []struct{ Address string }
			json.Unmarshal([]byte(mustRun(t, cmd("ip", "-j", "link", "show", "dev", dev))), &rows)
			return rows[0].Address
		}
		script := `import socket,struct,sys
def check(data):
 if len(data)%2:data+=b'\0'
 n=sum(struct.unpack('!%dH'%(len(data)//2),data));n=(n>>16)+(n&65535);n+=(n>>16);return (~n)&65535
source=socket.inet_aton('9.9.9.9');dest=socket.inet_aton('192.0.2.10');tcp=struct.pack('!HHIIBBHHH',443,45000,1,0,80,16,1000,0,0);tcp=tcp[:16]+struct.pack('!H',check(source+dest+struct.pack('!BBH',0,6,len(tcp))+tcp))+tcp[18:];ip=struct.pack('!BBHHHBBH4s4s',69,0,40,1,0,64,6,0,source,dest);ip=ip[:10]+struct.pack('!H',check(ip))+ip[12:];frame=bytes.fromhex(sys.argv[2].replace(':',''))+bytes.fromhex(sys.argv[3].replace(':',''))+b'\x08\x00'+ip+tcp;s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW);s.bind((sys.argv[1],0));s.send(frame)`
		mustRun(t, cmd("python3", "-c", script, peer, getMAC(wan), getMAC(peer)))
		time.Sleep(30 * time.Millisecond)
	}
	value := func() string {
		t.Helper()
		raw := mustRun(t, cmd("nft", "-j", "list", "map", "inet", smartTable, "wireos_profiles"))
		var decoded any
		json.Unmarshal([]byte(raw), &decoded)
		result := ""
		var walk func(any)
		walk = func(v any) {
			switch item := v.(type) {
			case map[string]any:
				for key, value := range item {
					if key == "data" {
						result = fmt.Sprint(value)
					}
					walk(value)
				}
			case []any:
				if len(item) == 2 {
					if _, ok := item[0].(map[string]any); ok {
						if value, ok := item[1].(string); ok {
							result = value
						}
					}
				}
				for _, value := range item {
					walk(value)
				}
			}
		}
		walk(decoded)
		if result == "" {
			t.Fatal("provider map did not learn TCP tuple", raw)
		}
		return result
	}
	send(0)
	first := value()
	send(1)
	second := value()
	t.Log("WireOS learned provider values", first, second)
	if first == second {
		t.Fatal("provider map retained a stale provider after a new ingress")
	}
	if !strings.Contains(second, "2") {
		t.Fatal("unexpected provider value", second)
	}
}
