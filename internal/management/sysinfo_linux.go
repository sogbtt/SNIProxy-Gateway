//go:build linux

package management

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// readProcessCPUTime 读取 /proc/self/stat 中的 utime+stime（按 Linux 常见 CLK_TCK=100 换算）。
func readProcessCPUTime() (time.Duration, bool) {
	data, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0, false
	}
	s := string(data)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return 0, false
	}
	fields := strings.Fields(s[idx+2:])
	// 跳过 comm 后的第 12、13 字段（0-indexed 为 11、12）分别是 utime 和 stime
	if len(fields) < 13 {
		return 0, false
	}
	utime, err1 := strconv.ParseUint(fields[11], 10, 64)
	stime, err2 := strconv.ParseUint(fields[12], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	ticks := utime + stime
	// Linux x86_64/arm64 用户态 USER_HZ 均为 100（每 tick = 10ms）
	return time.Duration(ticks) * 10 * time.Millisecond, true
}

// readProcessRSSBytes 读取 /proc/self/status 中的 VmRSS（真实容器物理常驻内存）。
func readProcessRSSBytes() uint64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
					return kb * 1024
				}
			}
		}
	}
	return 0
}
