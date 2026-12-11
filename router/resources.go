package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

type CoreMetric struct {
	ID     int     `json:"id"`
	Usage  float64 `json:"usage"`
	Ready  bool    `json:"ready"`
	Core   int     `json:"core"`
	Socket int     `json:"socket"`
	Node   int     `json:"node"`
	Online bool    `json:"online"`
}
type NUMAMetric struct {
	ID    int    `json:"id"`
	CPUs  string `json:"cpus"`
	Total uint64 `json:"total"`
	Free  uint64 `json:"free"`
}
type ProcessMetric struct {
	PID  int     `json:"pid"`
	Name string  `json:"name"`
	CPU  float64 `json:"cpu"`
	RSS  uint64  `json:"rss"`
}
type ResourceMetrics struct {
	Hostname             string            `json:"hostname"`
	OS                   string            `json:"os"`
	Kernel               string            `json:"kernel"`
	Architecture         string            `json:"architecture"`
	CPUModel             string            `json:"cpuModel"`
	OnlineCPUs           string            `json:"onlineCpus"`
	Cores                []CoreMetric      `json:"cores"`
	NUMA                 []NUMAMetric      `json:"numa"`
	Processes            []ProcessMetric   `json:"processes"`
	Memory               map[string]uint64 `json:"memory"`
	SwapTotal            uint64            `json:"swapTotal"`
	SwapUsed             uint64            `json:"swapUsed"`
	Available            uint64            `json:"available"`
	Cached               uint64            `json:"cached"`
	Load                 []float64         `json:"load"`
	AgentCPU             float64           `json:"agentCpu"`
	AgentRSS             uint64            `json:"agentRss"`
	ProcessSampleSeconds float64           `json:"processSampleSeconds"`
}
type resourceTicks struct{ Total, Idle uint64 }
type processReading struct {
	PID               int
	Name              string
	Ticks, Start, RSS uint64
}
type resourceSampler struct {
 processes []ProcessMetric
 processSampleSeconds float64
 previousAgent processReading
 agentAt time.Time
 scanProcesses func() map[int]processReading
 readAgent func()(processReading,error)

	previousCores     map[int]resourceTicks
	previousProcesses map[int]processReading
	previousAt        time.Time
	clockTicks        float64
	inventoryAt       time.Time
	inventory         ResourceMetrics
}

func newResourceSampler() *resourceSampler {
	hz := float64(100)
	if out, err := execute(cmd("getconf", "CLK_TCK")); err == nil {
		if value, err := strconv.ParseFloat(strings.TrimSpace(out), 64); err == nil && value > 0 {
			hz = value
		}
	}
	return &resourceSampler{clockTicks: hz, previousCores: map[int]resourceTicks{}, previousProcesses: map[int]processReading{}}
}
func resourceCoreTicks(data string) map[int]resourceTicks {
	result := map[int]resourceTicks{}
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		id, err := strconv.Atoi(strings.TrimPrefix(f[0], "cpu"))
		if err != nil {
			continue
		}
		var ticks resourceTicks
		valid := true
		for index, value := range f[1:] {
			if index >= 8 {
				break
			}
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				valid = false
				break
			}
			ticks.Total += n
			if index == 3 || index == 4 {
				ticks.Idle += n
			}
		}
		if valid {
			result[id] = ticks
		}
	}
	return result
}
func resourceUsage(now, previous resourceTicks) (float64, bool) {
	if now.Total <= previous.Total || now.Idle < previous.Idle {
		return 0, false
	}
	total := now.Total - previous.Total
	idle := now.Idle - previous.Idle
	if idle > total {
		return 0, false
	}
	return 100 * float64(total-idle) / float64(total), true
}
func memoryValues(data string) map[string]uint64 {
	result := map[string]uint64{}
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		for i, value := range f {
			if strings.HasSuffix(value, ":") && i+1 < len(f) {
				if n, err := strconv.ParseUint(f[i+1], 10, 64); err == nil {
					if i+2 < len(f) && f[i+2] == "kB" {
						n *= 1024
					}
					result[strings.TrimSuffix(value, ":")] = n
				}
				break
			}
		}
	}
	return result
}
func readInt(path string) int {
	n, err := strconv.Atoi(read(path))
	if err != nil {
		return -1
	}
	return n
}
func resourceInventory() ResourceMetrics {
	r := ResourceMetrics{Hostname: read("/proc/sys/kernel/hostname"), Kernel: read("/proc/sys/kernel/osrelease"), Architecture: runtime.GOARCH, Cores: []CoreMetric{}}
	for _, line := range strings.Split(read("/etc/os-release"), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			value := strings.TrimPrefix(line, "PRETTY_NAME=")
			if decoded, err := strconv.Unquote(value); err == nil {
				value = decoded
			}
			r.OS = value
			break
		}
	}
	for _, line := range strings.Split(read("/proc/cpuinfo"), "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 && strings.TrimSpace(parts[0]) == "model name" {
			r.CPUModel = strings.TrimSpace(parts[1])
			break
		}
	}
	entries, _ := os.ReadDir("/sys/devices/system/cpu")
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "cpu") {
			continue
		}
		id, err := strconv.Atoi(strings.TrimPrefix(entry.Name(), "cpu"))
		if err != nil {
			continue
		}
		base := "/sys/devices/system/cpu/" + entry.Name()
		node := -1
		nodes, _ := filepath.Glob(base + "/node[0-9]*")
		if len(nodes) > 0 {
			node, _ = strconv.Atoi(strings.TrimPrefix(filepath.Base(nodes[0]), "node"))
		}
		r.Cores = append(r.Cores, CoreMetric{ID: id, Core: readInt(base + "/topology/core_id"), Socket: readInt(base + "/topology/physical_package_id"), Node: node})
	}
	sort.Slice(r.Cores, func(i, j int) bool { return r.Cores[i].ID < r.Cores[j].ID })
	return r
}
func resourceProcess(pid int, data string) (processReading, error) {
	// comm can contain spaces and parentheses; parse the final ')' delimiter.
	left, right := strings.Index(data, "("), strings.LastIndex(data, ")")
	if left < 0 || right <= left {
		return processReading{}, fmt.Errorf("invalid process stat")
	}
	f := strings.Fields(data[right+1:])
	if len(f) < 22 {
		return processReading{}, fmt.Errorf("short process stat")
	}
	user, err := strconv.ParseUint(f[11], 10, 64)
	if err != nil {
		return processReading{}, err
	}
	system, err := strconv.ParseUint(f[12], 10, 64)
	if err != nil {
		return processReading{}, err
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return processReading{}, err
	}
	rss, err := strconv.ParseInt(f[21], 10, 64)
	if err != nil || rss < 0 {
		return processReading{}, fmt.Errorf("invalid process RSS")
	}
	return processReading{PID: pid, Name: data[left+1 : right], Ticks: user + system, Start: start, RSS: uint64(rss) * uint64(os.Getpagesize())}, nil
}
func processUsage(now, previous processReading, seconds, hz float64) float64 {
	if now.Start != previous.Start || now.Ticks < previous.Ticks || seconds <= 0 || hz <= 0 {
		return 0
	}
	return float64(now.Ticks-previous.Ticks) / hz / seconds * 100
}
func (s *resourceSampler) sample(now time.Time) ResourceMetrics {
	if s.inventoryAt.IsZero() || now.Sub(s.inventoryAt) >= time.Minute {
		s.inventory = resourceInventory()
		s.inventoryAt = now
	}
	r := s.inventory
	r.Cores = append([]CoreMetric{}, s.inventory.Cores...)
	currentCores := resourceCoreTicks(read("/proc/stat"))
	for i := range r.Cores {
		current, online := currentCores[r.Cores[i].ID]
		r.Cores[i].Online = online
		if old, ok := s.previousCores[r.Cores[i].ID]; ok && online {
			r.Cores[i].Usage, r.Cores[i].Ready = resourceUsage(current, old)
		}
	}
	s.previousCores = currentCores
	r.OnlineCPUs = read("/sys/devices/system/cpu/online")
	r.Memory = memoryValues(read("/proc/meminfo"))
	r.Available = r.Memory["MemAvailable"]
	r.SwapTotal = r.Memory["SwapTotal"]
	if r.SwapTotal >= r.Memory["SwapFree"] {
		r.SwapUsed = r.SwapTotal - r.Memory["SwapFree"]
	}
	r.Cached = r.Memory["Cached"] + r.Memory["SReclaimable"]
	r.Load = []float64{}
	for i, value := range strings.Fields(read("/proc/loadavg")) {
		if i == 3 {
			break
		}
		n, err := strconv.ParseFloat(value, 64)
		if err == nil {
			r.Load = append(r.Load, n)
		}
	}
	r.NUMA = []NUMAMetric{}
	nodes, _ := filepath.Glob("/sys/devices/system/node/node[0-9]*")
	for _, base := range nodes {
		id, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(base), "node"))
		if err != nil {
			continue
		}
		values := memoryValues(read(base + "/meminfo"))
		r.NUMA = append(r.NUMA, NUMAMetric{ID: id, CPUs: read(base + "/cpulist"), Total: values["MemTotal"], Free: values["MemFree"]})
	}
	sort.Slice(r.NUMA, func(i, j int) bool { return r.NUMA[i].ID < r.NUMA[j].ID })
 s.sampleProcesses(now,&r)
	return r
}

const resourceProcessInterval = 10*time.Second

func readResourceProcesses()map[int]processReading{
 rows:=map[int]processReading{};entries,_:=os.ReadDir("/proc")
 for _,entry:=range entries{pid,err:=strconv.Atoi(entry.Name());if err!=nil{continue};reading,err:=resourceProcess(pid,read("/proc/"+entry.Name()+"/stat"));if err==nil{rows[pid]=reading}}
 return rows
}
func(s *resourceSampler)sampleProcesses(now time.Time,r *ResourceMetrics){
 readAgent:=s.readAgent;if readAgent==nil{readAgent=func()(processReading,error){pid:=os.Getpid();return resourceProcess(pid,read(fmt.Sprintf("/proc/%d/stat",pid)))}}
 if agent,err:=readAgent();err==nil{
  if !s.agentAt.IsZero(){r.AgentCPU=processUsage(agent,s.previousAgent,now.Sub(s.agentAt).Seconds(),s.clockTicks)}
  r.AgentRSS=agent.RSS;s.previousAgent=agent;s.agentAt=now
 }
 if s.previousAt.IsZero()||now.Before(s.previousAt)||now.Sub(s.previousAt)>=resourceProcessInterval{
  seconds:=now.Sub(s.previousAt).Seconds();if s.previousAt.IsZero(){seconds=0}
  scan:=s.scanProcesses;if scan==nil{scan=readResourceProcesses};current:=scan();rows:=make([]ProcessMetric,0,len(current))
  for pid,reading:=range current{usage:=float64(0);if old,ok:=s.previousProcesses[pid];ok{usage=processUsage(reading,old,seconds,s.clockTicks)};rows=append(rows,ProcessMetric{PID:pid,Name:reading.Name,CPU:usage,RSS:reading.RSS})}
  sort.Slice(rows,func(i,j int)bool{if rows[i].CPU!=rows[j].CPU{return rows[i].CPU>rows[j].CPU};if rows[i].RSS!=rows[j].RSS{return rows[i].RSS>rows[j].RSS};return rows[i].PID<rows[j].PID})
  if len(rows)>12{rows=rows[:12]};s.processes=rows;s.previousProcesses=current;s.previousAt=now;s.processSampleSeconds=seconds
 }
 r.Processes=append([]ProcessMetric{},s.processes...);r.ProcessSampleSeconds=s.processSampleSeconds
}
