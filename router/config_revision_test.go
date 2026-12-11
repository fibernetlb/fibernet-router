package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestConfigurationRevisionTracksCommitsWithoutContent(t *testing.T) {
	dir := t.TempDir()
	if configurationDiskRevision(dir) != "" {
		t.Fatal("missing config has revision")
	}
	file := filepath.Join(dir, "config.json")
	if err := os.WriteFile(file, []byte(`{"secret":"never-return-this"}`), 0600); err != nil {
		t.Fatal(err)
	}
	first := configurationDiskRevision(dir)
	if first == "" || first != configurationDiskRevision(dir) {
		t.Fatal("unstable revision")
	}
	stamp := time.Now().Add(time.Second)
	if err := os.Chtimes(file, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if first == configurationDiskRevision(dir) {
		t.Fatal("committed change not detected")
	}
}
