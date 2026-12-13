//go:build !linux

package main

import (
	"errors"
	"time"
)

// Only the Linux operator includes the console's preparation contract.
const consoleSnapshotLimit = 4 << 20

func prepareConsoleRoster(_ []byte, _, _ string, _ time.Time) (rosterPreparation, error) {
	return nil, errors.New("console inventory comparison requires Linux")
}
