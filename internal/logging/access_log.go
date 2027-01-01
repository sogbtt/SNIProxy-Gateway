package logging

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mosajjal/sniproxy/v2/internal/policy"
	"github.com/rs/zerolog"
)

const (
	// DefaultMaxEntries 默认内存保留的最大访问日志条数。
	DefaultMaxEntries = 10000
	// DefaultMaxFileBytes 默认单日志文件滚动上限（10 MiB），防止占满软路由存储。
	DefaultMaxFileBytes int64 = 10 * 1024 * 1024
)

// AccessEntry 表示一条结构化的 DNS/HTTP/HTTPS 访问审计记录。
type AccessEntry struct {
	ID        uint64        `json:"id"`
	Timestamp time.Time     `json:"timestamp"`
	Protocol  string        `json:"protocol"` // dns / http / https
	ClientIP  string        `json:"client_ip"`
	Domain    string        `json:"domain"`
	QueryType string        `json:"query_type,omitempty"` // DNS 记录类型，如 A / AAAA / HTTPS
	Action    policy.Action `json:"action"`
	Reason    policy.Reason `json:"reason"`
	TargetIP  string        `json:"target_ip,omitempty"`
	Detail    string        `json:"detail,omitempty"`
}

// Options 配置有界访问日志存储。
type Options struct {
	MaxEntries   int
	Retention    time.Duration
	FilePath     string
	MaxFileBytes int64
	Logger       *zerolog.Logger
}

// Filter 定义访问日志检索过滤条件。
type Filter struct {
	Protocol string
	Action   policy.Action
	Reason   policy.Reason
	ClientIP string
	Keyword  string // 匹配 domain / client_ip / detail / reason
	Limit    int
}

// Store 是并发安全的有界访问日志存储器。
type Store struct {
	mu           sync.RWMutex
	entries      []AccessEntry
	head         int
	count        int
	capacity     int
	retention    time.Duration
	filePath     string
	maxFileBytes int64
	file         *os.File
	fileSize     int64
	logger       *zerolog.Logger
	nextID       atomic.Uint64
}

// NewStore 初始化有界访问日志存储器。
func NewStore(opts Options) (*Store, error) {
	capN := opts.MaxEntries
	if capN <= 0 {
		capN = DefaultMaxEntries
	}
	maxBytes := opts.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileBytes
	}

	s := &Store{
		entries:      make([]AccessEntry, capN),
		capacity:     capN,
		retention:    opts.Retention,
		filePath:     strings.TrimSpace(opts.FilePath),
		maxFileBytes: maxBytes,
		logger:       opts.Logger,
	}

	if s.filePath != "" {
		if err := s.openFileLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) openFileLocked() error {
	dir := filepath.Dir(s.filePath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(s.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	s.file = f
	s.fileSize = info.Size()
	return nil
}

// Record 记录一条访问日志。超出容量时自动覆盖最旧记录。
func (s *Store) Record(entry AccessEntry) AccessEntry {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	entry.ID = s.nextID.Add(1)

	s.mu.Lock()
	idx := (s.head + s.count) % s.capacity
	if s.count < s.capacity {
		s.entries[idx] = entry
		s.count++
	} else {
		s.entries[s.head] = entry
		s.head = (s.head + 1) % s.capacity
	}
	s.appendFileLocked(entry)
	s.mu.Unlock()

	if s.logger != nil {
		evt := s.logger.Info()
		if entry.Action == policy.ActionDeny {
			evt = s.logger.Warn()
		}
		evt.
			Str("protocol", entry.Protocol).
			Str("client_ip", entry.ClientIP).
			Str("domain", entry.Domain).
			Str("action", string(entry.Action)).
			Str("reason", string(entry.Reason)).
			Str("qtype", entry.QueryType).
			Str("target_ip", entry.TargetIP).
			Str("detail", entry.Detail).
			Msg("gateway access")
	}
	return entry
}

func (s *Store) appendFileLocked(entry AccessEntry) {
	if s.file == nil {
		return
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line = append(line, '\n')
	if s.fileSize+int64(len(line)) > s.maxFileBytes {
		_ = s.file.Close()
		s.file = nil
		_ = os.Rename(s.filePath, s.filePath+".1")
		if err := s.openFileLocked(); err != nil {
			return
		}
	}
	n, err := s.file.Write(line)
	if err == nil {
		s.fileSize += int64(n)
	}
}

// Query 按过滤条件检索访问日志，按时间倒序（最新在前）返回。
func (s *Store) Query(f Filter) []AccessEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.count == 0 {
		return nil
	}

	var cutoff time.Time
	if s.retention > 0 {
		cutoff = time.Now().UTC().Add(-s.retention)
	}
	kw := strings.ToLower(strings.TrimSpace(f.Keyword))
	proto := strings.ToLower(strings.TrimSpace(f.Protocol))
	client := strings.TrimSpace(f.ClientIP)

	limit := f.Limit
	if limit <= 0 || limit > s.count {
		limit = s.count
	}
	out := make([]AccessEntry, 0, limit)

	for i := s.count - 1; i >= 0; i-- {
		e := s.entries[(s.head+i)%s.capacity]
		if !cutoff.IsZero() && e.Timestamp.Before(cutoff) {
			break
		}
		if proto != "" && strings.ToLower(e.Protocol) != proto {
			continue
		}
		if f.Action != "" && e.Action != f.Action {
			continue
		}
		if f.Reason != "" && e.Reason != f.Reason {
			continue
		}
		if client != "" && e.ClientIP != client {
			continue
		}
		if kw != "" {
			if !strings.Contains(strings.ToLower(e.Domain), kw) &&
				!strings.Contains(strings.ToLower(e.ClientIP), kw) &&
				!strings.Contains(strings.ToLower(string(e.Reason)), kw) &&
				!strings.Contains(strings.ToLower(e.Detail), kw) {
				continue
			}
		}
		out = append(out, e)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// Count 返回当前内存中保存的日志条数。
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.count
}

// Clear 清空内存日志缓冲（如开启文件落盘，也截断当前日志文件）。
func (s *Store) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.entries {
		s.entries[i] = AccessEntry{}
	}
	s.head = 0
	s.count = 0
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
		_ = os.Remove(s.filePath)
		_ = os.Remove(s.filePath + ".1")
		return s.openFileLocked()
	}
	return nil
}

// SetRetention 动态更新日志保留周期。
func (s *Store) SetRetention(d time.Duration) {
	s.mu.Lock()
	s.retention = d
	s.mu.Unlock()
}

// Close 关闭底层日志文件句柄。
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file != nil {
		err := s.file.Close()
		s.file = nil
		return err
	}
	return nil
}
