//go:build windows

package management

import (
	"syscall"
	"time"
)

func readProcessCPUTime() (time.Duration, bool) {
	h, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, false
	}
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return 0, false
	}
	total100ns := filetimeToUint64(kernel) + filetimeToUint64(user)
	return time.Duration(total100ns) * 100 * time.Nanosecond, true
}

func filetimeToUint64(ft syscall.Filetime) uint64 {
	return (uint64(ft.HighDateTime) << 32) | uint64(ft.LowDateTime)
}

func readProcessRSSBytes() uint64 {
	return 0
}
