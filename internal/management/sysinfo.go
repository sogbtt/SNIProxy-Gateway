package management

import (
	"context"
	"math"
	"runtime"
	"sync"
	"time"
)

// SystemMetrics 表示当前网关进程的真实资源占用快照。
type SystemMetrics struct {
	CPUPercent    float64 `json:"cpu_percent"`
	MemoryRSSMB   float64 `json:"memory_rss_mb"`
	MemoryHeapMB  float64 `json:"memory_heap_mb"`
	MemorySysMB   float64 `json:"memory_sys_mb"`
	NumGoroutine  int     `json:"num_goroutine"`
	NumCPU        int     `json:"num_cpu"`
	GoVersion     string  `json:"go_version"`
	GOOS          string  `json:"goos"`
	GOARCH        string  `json:"goarch"`
}

// SystemMonitor 周期性采样当前进程真实 CPU 与内存占用，零外部依赖。
type SystemMonitor struct {
	mu           sync.RWMutex
	cpuPercent   float64
	lastCPUTime  time.Duration
	lastSampleAt time.Time
	hasLast      bool
}

// NewSystemMonitor 创建进程资源监控器。
func NewSystemMonitor() *SystemMonitor {
	m := &SystemMonitor{}
	m.sampleCPU()
	return m
}

// Start 启动后台低频采样（每秒一次），随 ctx 取消自动退出。
func (m *SystemMonitor) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.sampleCPU()
			}
		}
	}()
}

func (m *SystemMonitor) sampleCPU() {
	cpuDur, ok := readProcessCPUTime()
	if !ok {
		return
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hasLast {
		wall := now.Sub(m.lastSampleAt)
		if wall > 0 {
			deltaCPU := cpuDur - m.lastCPUTime
			if deltaCPU < 0 {
				deltaCPU = 0
			}
			cores := float64(runtime.NumCPU())
			if cores < 1 {
				cores = 1
			}
			pct := (float64(deltaCPU) / float64(wall) / cores) * 100.0
			if pct > 100.0 {
				pct = 100.0
			}
			m.cpuPercent = math.Round(pct*10) / 10
		}
	}
	m.lastCPUTime = cpuDur
	m.lastSampleAt = now
	m.hasLast = true
}

// Snapshot 返回当前进程的真实资源占用数据。
func (m *SystemMonitor) Snapshot() SystemMetrics {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	m.mu.RLock()
	cpuPct := m.cpuPercent
	m.mu.RUnlock()

	rssBytes := readProcessRSSBytes()
	if rssBytes == 0 {
		// 非 Linux 平台无法读取 /proc/self/status 时回退至 Go 运行时 Sys 内存
		rssBytes = ms.Sys
	}

	const mb = 1024.0 * 1024.0
	return SystemMetrics{
		CPUPercent:   cpuPct,
		MemoryRSSMB:  math.Round((float64(rssBytes)/mb)*10) / 10,
		MemoryHeapMB: math.Round((float64(ms.HeapInuse)/mb)*10) / 10,
		MemorySysMB:  math.Round((float64(ms.Sys)/mb)*10) / 10,
		NumGoroutine: runtime.NumGoroutine(),
		NumCPU:       runtime.NumCPU(),
		GoVersion:    runtime.Version(),
		GOOS:         runtime.GOOS,
		GOARCH:       runtime.GOARCH,
	}
}
