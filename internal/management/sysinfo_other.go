//go:build !linux && !windows

package management

import "time"

func readProcessCPUTime() (time.Duration, bool) {
	return 0, false
}

func readProcessRSSBytes() uint64 {
	return 0
}
