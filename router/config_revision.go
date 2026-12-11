package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// Commits atomically replace config.json. Its file identity is a cheap change
// signal: status polls never read or hash the large configuration payload.
func configurationDiskRevision(dir string) string {
	info, err := os.Stat(filepath.Join(dir, "config.json"))
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x-%x", info.ModTime().UnixNano(), info.Size())
}
