package main

import (
	"strings"
	"testing"
	"time"
)

func TestQoSAdaptiveThresholdAndHysteresis(t *testing.T) {
	commands := []string{}
	p := defaultQoS()
	p.Enabled = true
	s := &Server{QoS: &qosMonitor{Profile: p}, Engine: &Engine{Run: func(c Command) (string, error) {
		commands = append(commands, strings.Join(c.Args, " "))
		return "", nil
	}}}
	at := time.Unix(1800000000, 0)
	bytes := uint64(0)
	sample := func(rate float64) {
		s.observeQoS(Metrics{At: at, Interfaces: []InterfaceMetric{{Name: p.Provider, Index: 4, RxBytes: bytes}}})
		at = at.Add(2 * time.Second)
		bytes += uint64(rate * 1e6 * 2 / 8)
	}
	sample(159)
	sample(160)
	if s.QoS.PriorityActive || len(commands) != 0 {
		t.Fatal("priority enabled below 80%")
	}
	sample(170)
	if !s.QoS.PriorityActive || len(commands) != 2 || !strings.Contains(commands[0], "rate 175000kbit") || !strings.Contains(commands[1], "rate 20000kbit") {
		t.Fatal("160 Mbps did not engage priority", commands)
	}
	sample(150)
	sample(139)
	if len(commands) != 2 {
		t.Fatal("mode flapped above release threshold")
	}
	for i := 0; i < 5; i++ {
		sample(139)
	}
	if !s.QoS.PriorityActive {
		t.Fatal("released before ten seconds below 70%")
	}
	sample(139)
	if s.QoS.PriorityActive || len(commands) != 4 || !strings.Contains(commands[2], "rate 97500kbit") {
		t.Fatal("normal sharing not restored", commands)
	}
	before := len(commands)
	bytes = 0
	sample(0)
	if len(commands) != before {
		t.Fatal("counter reset caused a false transition")
	}
}
func TestQoSClassCounterCompatibility(t *testing.T) {
	rows, err := qosClassCounters("class htb 7100:11 parent 7100:1\n Sent 82200 bytes 100 pkt (dropped 2, overlimits 7 requeues 0)\n backlog 2Kb 2p requeues 0\nclass fq_codel 7111:3 parent 7111:\n (dropped 0, overlimits 0 requeues 0)\n")
	if err != nil || len(rows) != 1 || rows[0].Bytes != 82200 || rows[0].Packets != 100 || rows[0].Drops != 2 || rows[0].Overlimits != 7 || rows[0].Backlog != 2000 {
		t.Fatal(rows, err)
	}
	if _, err = qosClassCounters("unreadable counters"); err == nil {
		t.Fatal("unknown counters displayed as zero")
	}
}
