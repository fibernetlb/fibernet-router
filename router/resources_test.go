package main

import (
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
 "time"
)

func TestResourceCPUAccounting(t *testing.T) {
	values := resourceCoreTicks("cpu 100 0 10 200 0 0 0 0 100 0\ncpu0 100 0 10 200 5 2 3 0 100 0\ncpu1 50 0 5 80 0 0 0 0\n")
	if len(values) != 2 || values[0].Total != 320 || values[0].Idle != 205 {
		t.Fatalf("guest ticks should not be counted twice: %+v", values)
	}
	pct, ok := resourceUsage(resourceTicks{Total: 200, Idle: 130}, resourceTicks{Total: 100, Idle: 50})
	if !ok || math.Abs(pct-20) > .001 {
		t.Fatalf("usage=%f ready=%v", pct, ok)
	}
	if _, ok := resourceUsage(resourceTicks{Total: 99, Idle: 40}, resourceTicks{Total: 100, Idle: 50}); ok {
		t.Fatal("counter reset should not produce usage")
	}
	if _, ok := resourceUsage(resourceTicks{Total: 200, Idle: 300}, resourceTicks{Total: 100, Idle: 50}); ok {
		t.Fatal("invalid idle delta should not produce usage")
	}
}
func TestMemoryAndNUMACounters(t *testing.T) {
	m := memoryValues("MemTotal: 1024 kB\nMemAvailable: 256 kB\nNode 0 MemFree: 123 kB\ninvalid: x kB\n")
	if m["MemTotal"] != 1048576 || m["MemAvailable"] != 262144 || m["MemFree"] != 125952 {
		t.Fatal(m)
	}
}
func TestProcessStatsWithParentheses(t *testing.T) {
	fields := make([]string, 22)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[11] = "40"
	fields[12] = "10"
	fields[19] = "123"
	fields[21] = "4"
	p, err := resourceProcess(42, fmt.Sprintf("42 (worker (queue)) %s", strings.Join(fields, " ")))
	if err != nil || p.Name != "worker (queue)" || p.Ticks != 50 || p.Start != 123 || p.RSS != uint64(4*os.Getpagesize()) {
		t.Fatalf("%+v %v", p, err)
	}
	old := p
	old.Ticks = 30
	if got := processUsage(p, old, 2, 100); got != 10 {
		t.Fatal(got)
	}
	old.Start = 122
	if got := processUsage(p, old, 2, 100); got != 0 {
		t.Fatal("PID reuse must not create a CPU spike")
	}
	if _, err := resourceProcess(42, "42 (bad) S 0"); err == nil {
		t.Fatal("short process stats must be skipped")
	}
}

func TestProcessSamplingCadenceAndAccounting(t *testing.T){
 base:=time.Unix(1700000000,0);calls:=0;process:=processReading{PID:7,Name:"worker",Ticks:100,Start:1,RSS:4096};agent:=processReading{PID:9,Name:"natdeck",Ticks:10,Start:2,RSS:8192}
 s:=&resourceSampler{clockTicks:100,previousProcesses:map[int]processReading{},scanProcesses:func()map[int]processReading{calls++;return map[int]processReading{7:process}},readAgent:func()(processReading,error){return agent,nil}}
 sample:=func(seconds int)ResourceMetrics{var r ResourceMetrics;s.sampleProcesses(base.Add(time.Duration(seconds)*time.Second),&r);return r}
 first:=sample(0);if calls!=1||first.AgentCPU!=0||first.Processes[0].CPU!=0{t.Fatal(first,calls)}
 agent.Ticks=30;second:=sample(2);if calls!=1||second.AgentCPU!=10||second.AgentRSS!=8192{t.Fatal(second,calls)}
 second.Processes[0].Name="mutated client copy";if sample(8).Processes[0].Name!="worker"||calls!=1{t.Fatal("cached metrics aliased or process scan ran early")}
 process.Ticks=300;agent.Ticks=50;tenth:=sample(10);if calls!=2||tenth.ProcessSampleSeconds!=10||tenth.Processes[0].CPU!=20||tenth.AgentCPU!=10{t.Fatal(tenth,calls)}
 if first.Processes[0].CPU!=0{t.Fatal("previous metric snapshot mutated")}
 process.Start=3;process.Ticks=900;if sample(20).Processes[0].CPU!=0{t.Fatal("reused PID produced a spike")}
 if sample(1).Processes[0].CPU!=0||calls!=4{t.Fatal("clock rollback did not reset process sampling")}
}
