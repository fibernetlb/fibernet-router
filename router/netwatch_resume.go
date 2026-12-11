package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"time"
)

type netwatchResume struct {
	Created  int64 `json:"created"`
	Monitors []struct {
		Config netwatchConfig `json:"config"`
		State  string         `json:"state"`
	} `json:"monitors"`
}

// Installer-only checkpoint retains confirmed states without replaying initial
// scripts. Genuine transitions still run; ordinary boots are unchanged.
func readNetwatchResume(path string, configs []netwatchConfig) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var checkpoint netwatchResume
	if err = json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&checkpoint); err != nil {
		return nil, err
	}
	age := time.Now().Unix() - checkpoint.Created
	if age < 0 || age > 120 {
		return nil, errors.New("expired Netwatch installation checkpoint")
	}
	states := map[string]string{}
	for _, c := range configs {
		if c.Disabled {
			continue
		}
		for _, row := range checkpoint.Monitors {
			if reflect.DeepEqual(c, row.Config) && (row.State == "up" || row.State == "down") {
				states[c.ID] = row.State
				break
			}
		}
		if states[c.ID] == "" {
			return nil, errors.New("Netwatch settings changed during installation")
		}
	}
	return states, nil
}
