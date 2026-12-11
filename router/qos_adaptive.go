package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type qosMonitor struct {
	Profile        QoSProfile `json:"-"`
	PriorityActive bool       `json:"priorityActive"`
	DownloadMbps   float64    `json:"downloadMbps"`
	SampleAt       time.Time  `json:"sampleAt"`
	LastError      string     `json:"lastError"`
	previous       InterfaceMetric
	previousAt     time.Time
	lowSince       time.Time
}

// Called by the existing two-second sampler, also while the browser is closed.
// Only a mode transition issues tc commands. No process scan or extra ticker.
func (s *Server) observeQoS(m Metrics) {
	s.Engine.mu.Lock()
	defer s.Engine.mu.Unlock()
	q := s.QoS
	if q == nil || !q.Profile.Enabled || s.Demo {
		return
	}
	var current InterfaceMetric
	found := false
	for _, v := range m.Interfaces {
		if v.Name == q.Profile.Provider {
			current = v
			found = true
			break
		}
	}
	if !found {
		q.previousAt = time.Time{}
		q.LastError = "Provider interface is missing; QoS bandwidth monitoring is unavailable"
		return
	}
	dt := m.At.Sub(q.previousAt).Seconds()
	valid := !q.previousAt.IsZero() && dt > 0 && dt <= 30 && current.Index == q.previous.Index && current.RxBytes >= q.previous.RxBytes
	previous := q.previous
	q.previous = current
	q.previousAt = m.At
	if !valid {
		q.lowSince = time.Time{}
		return
	}
	q.DownloadMbps = float64(current.RxBytes-previous.RxBytes) * 8 / dt / 1e6
	q.SampleAt = m.At
	threshold := float64(q.Profile.PurchasedMbps*q.Profile.ActivationPercent) / 100
	release := float64(q.Profile.PurchasedMbps*(q.Profile.ActivationPercent-10)) / 100
	desired := q.PriorityActive
	if q.DownloadMbps >= threshold {
		desired = true
		q.lowSince = time.Time{}
	} else if q.PriorityActive && q.DownloadMbps < release {
		if q.lowSince.IsZero() {
			q.lowSince = m.At
		}
		if m.At.Sub(q.lowSince) >= 10*time.Second {
			desired = false
		}
	} else {
		q.lowSince = time.Time{}
	}
	if desired == q.PriorityActive {
		return
	}
	for _, command := range qosClassCommands(q.Profile, desired)[1:] {
		if _, err := s.Engine.Run(command); err != nil {
			q.LastError = "QoS priority switch failed: " + err.Error()
			for _, undo := range qosClassCommands(q.Profile, q.PriorityActive)[1:] {
				if _, e := s.Engine.Run(undo); e != nil {
					q.LastError += "; previous allocation could not be fully restored"
				}
			}
			return
		}
	}
	q.PriorityActive = desired
	q.LastError = ""
	q.lowSince = time.Time{}
}

type qosClassStat struct {
	Kind       string `json:"kind"`
	Handle     string `json:"handle"`
	Bytes      uint64 `json:"bytes"`
	Packets    uint64 `json:"packets"`
	Drops      uint64 `json:"drops"`
	Overlimits uint64 `json:"overlimits"`
	Backlog    uint64 `json:"backlog"`
}

func qosClassCounters(out string) ([]qosClassStat, error) {
	result := []qosClassStat{}
	if strings.TrimSpace(out) == "" {
		return result, nil
	}
	if json.Valid([]byte(out)) {
		if err := json.Unmarshal([]byte(out), &result); err != nil {
			return nil, err
		}
		filtered := []qosClassStat{}
		for _, row := range result {
			if row.Kind == "htb" && strings.HasPrefix(row.Handle, qosHandle) {
				filtered = append(filtered, row)
			}
		}
		return filtered, nil
	}
	index := -1
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "class ") {
			index = -1
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[1] == "htb" && strings.HasPrefix(fields[2], qosHandle) {
				result = append(result, qosClassStat{Kind: "htb", Handle: fields[2]})
				index = len(result) - 1
			}
			continue
		}
		if index < 0 {
			continue
		}
		row := &result[index]
		if strings.HasPrefix(line, "Sent ") {
			if n, _ := fmt.Sscanf(line, "Sent %d bytes %d pkt (dropped %d, overlimits %d", &row.Bytes, &row.Packets, &row.Drops, &row.Overlimits); n != 4 {
				return nil, errors.New("cannot parse QoS class counters")
			}
		}
		if strings.HasPrefix(line, "backlog ") {
			fields := strings.Fields(line)
			if len(fields) > 1 {
				value := strings.TrimSuffix(fields[1], "b")
				multiplier := uint64(1)
				if len(value) > 0 {
					switch strings.ToUpper(value[len(value)-1:]) {
					case "K":
						multiplier = 1000
					case "M":
						multiplier = 1000000
					case "G":
						multiplier = 1000000000
					}
					if multiplier > 1 {
						value = value[:len(value)-1]
					}
				}
				v, err := strconv.ParseFloat(value, 64)
				if err != nil || v < 0 {
					return nil, errors.New("cannot parse QoS backlog")
				}
				row.Backlog = uint64(v * float64(multiplier))
			}
		}
	}
	if len(result) == 0 {
		return nil, errors.New("QoS counters are unavailable")
	}
	return result, nil
}
