package main

import (
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	resourceCPU = iota
	resourcePeakCPU
	resourceMemoryUsed
	resourceMemoryAvailable
	resourceMemoryTotal
	resourceSwapUsed
	resourceSwapTotal
	resourceLoad1
	resourceLoad5
	resourceLoad15
	resourceMetricCount
)

var resourceMetricNames = [resourceMetricCount]string{"cpu", "peakCpu", "memoryUsed", "memoryAvailable", "memoryTotal", "swapUsed", "swapTotal", "load1", "load5", "load15"}

type resourceObservation struct {
	At     time.Time
	Values [resourceMetricCount]*float64
}

// Saved graphs require only three small proc files, never process scans,
// inventory commands, iproute2, FRR or the full dashboard sampler.
type resourceGaugeSampler struct {
	Read     func(string) string
	Previous map[int]resourceTicks
}

func resourceFinite(v float64) bool     { return v >= 0 && !math.IsNaN(v) && !math.IsInf(v, 0) }
func resourceNumber(v float64) *float64 { return &v }

func (s *resourceGaugeSampler) sample(now time.Time) resourceObservation {
	out := resourceObservation{At: now}
	readFile := s.Read
	if readFile == nil {
		readFile = read
	}
	current := resourceCoreTicks(readFile("/proc/stat"))
	var total, idle uint64
	var peak float64
	ready := false
	for id, ticks := range current {
		previous, found := s.Previous[id]
		usage, valid := resourceUsage(ticks, previous)
		if !found || !valid {
			continue
		}
		total += ticks.Total - previous.Total
		idle += ticks.Idle - previous.Idle
		peak = math.Max(peak, usage)
		ready = true
	}
	s.Previous = current
	if ready && total > 0 && idle <= total {
		out.Values[resourceCPU] = resourceNumber(100 * float64(total-idle) / float64(total))
		out.Values[resourcePeakCPU] = resourceNumber(peak)
	}
	memory := memoryValues(readFile("/proc/meminfo"))
	if total, ok := memory["MemTotal"]; ok && total > 0 {
		available, hasAvailable := memory["MemAvailable"]
		if !hasAvailable {
			available, hasAvailable = memory["MemFree"]
		}
		out.Values[resourceMemoryTotal] = resourceNumber(float64(total))
		if hasAvailable {
			if available > total {
				available = total
			}
			out.Values[resourceMemoryAvailable] = resourceNumber(float64(available))
			out.Values[resourceMemoryUsed] = resourceNumber(float64(total - available))
		}
	}
	if total, ok := memory["SwapTotal"]; ok {
		out.Values[resourceSwapTotal] = resourceNumber(float64(total))
		if free, found := memory["SwapFree"]; found {
			if free > total {
				free = total
			}
			out.Values[resourceSwapUsed] = resourceNumber(float64(total - free))
		}
	}
	fields := strings.Fields(readFile("/proc/loadavg"))
	for i := 0; i < 3 && i < len(fields); i++ {
		if v, err := strconv.ParseFloat(fields[i], 64); err == nil && resourceFinite(v) && v <= 1e9 {
			out.Values[resourceLoad1+i] = resourceNumber(v)
		}
	}
	return out
}
