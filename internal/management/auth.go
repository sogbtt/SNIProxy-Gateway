package management

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/scrypt"
)

const (
	sessionCookieName = "sniproxy_gw_session"
	maxActiveSessions = 64
	minPasswordLen    = 8

	scryptN      = 32768
	scryptR      = 8
	scryptP      = 1
	scryptKeyLen = 32

	rateLimitWindow    = 5 * time.Minute
	rateLimitMaxFails  = 8
	rateLimitLockAfter = 5 * time.Minute
)

var (
	ErrAuthNotInitialized = errors.New("管理员密码尚未初始化")
	ErrAlreadyInitialized = errors.New("管理员密码已初始化，无法重复设置")
	ErrInvalidCredentials = errors.New("管理员密码错误")
	ErrWeakPassword       = errors.New("管理员密码长度至少需要 8 位")
	ErrRateLimited        = errors.New("登录失败次数过多，请稍后再试")
)

type storedCredentials struct {
	Algorithm string    `json:"algorithm"`
	Salt      string    `json:"salt"`
	Hash      string    `json:"hash"`
	UpdatedAt time.Time `json:"updated_at"`
}

type sessionEntry struct {
	Token     string
	CSRFToken string
	ClientIP  string
	CreatedAt time.Time
	ExpiresAt time.Time
}

type failTracker struct {
	failures    []time.Time
	lockedUntil time.Time
}

// AuthManager 独立管理管理员密码哈希（scrypt）、有界内存 Session、CSRF Token 及登录限流。
// 密码凭据仅存储在独立 auth.json（0600），绝不混入 gateway.yaml 配置导出或访问日志。
type AuthManager struct {
	mu           sync.RWMutex
	authFilePath string
	creds        *storedCredentials
	sessions     map[string]*sessionEntry
	limiters     map[string]*failTracker
}

// NewAuthManager 初始化认证管理器。若 authFile 存在则加载；若不存在且传入 initPassword 则安全初始化并落盘。
func NewAuthManager(authFilePath string, initPassword string) (*AuthManager, error) {
	am := &AuthManager{
		authFilePath: strings.TrimSpace(authFilePath),
		sessions:     make(map[string]*sessionEntry),
		limiters:     make(map[string]*failTracker),
	}

	if am.authFilePath != "" {
		data, err := os.ReadFile(am.authFilePath) //nolint:gosec // G304 - 来自管理员显式配置路径
		if err == nil {
			var creds storedCredentials
			if err := json.Unmarshal(data, &creds); err != nil {
				return nil, fmt.Errorf("failed to parse auth file %q: %w", am.authFilePath, err)
			}
			if creds.Salt == "" || creds.Hash == "" {
				return nil, fmt.Errorf("corrupt auth file %q: missing salt or hash", am.authFilePath)
			}
			am.creds = &creds
			return am, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("failed to read auth file %q: %w", am.authFilePath, err)
		}
	}

	if strings.TrimSpace(initPassword) != "" {
		if err := am.SetupInitialPassword(initPassword); err != nil {
			return nil, err
		}
	}
	return am, nil
}

// IsInitialized 返回是否已设置管理员密码。
func (a *AuthManager) IsInitialized() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.creds != nil
}

// SetupInitialPassword 仅在尚未初始化时设置初始管理员密码并原子落盘。
func (a *AuthManager) SetupInitialPassword(password string) error {
	if len(password) < minPasswordLen {
		return ErrWeakPassword
	}
	creds, err := hashPassword(password)
	if err != nil {
		return err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.creds != nil {
		return ErrAlreadyInitialized
	}
	if err := a.saveCredsLocked(creds); err != nil {
		return err
	}
	a.creds = creds
	return nil
}

// ChangePassword 校验旧密码后更新为新密码，并立即吊销所有现有 Session（随后可由调用方签发新 Session）。
func (a *AuthManager) ChangePassword(oldPassword, newPassword string) error {
	if len(newPassword) < minPasswordLen {
		return ErrWeakPassword
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.creds == nil {
		return ErrAuthNotInitialized
	}
	if !verifyPassword(oldPassword, a.creds) {
		return ErrInvalidCredentials
	}
	creds, err := hashPassword(newPassword)
	if err != nil {
		return err
	}
	if err := a.saveCredsLocked(creds); err != nil {
		return err
	}
	a.creds = creds
	a.sessions = make(map[string]*sessionEntry)
	return nil
}

// Login 验证密码并签发新的 Session 与 CSRF Token；触发限流时返回 ErrRateLimited 与剩余锁定秒数。
func (a *AuthManager) Login(clientIP, password string, ttl time.Duration) (sess *sessionEntry, retryAfterSec int, err error) {
	now := time.Now().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.creds == nil {
		return nil, 0, ErrAuthNotInitialized
	}

	tracker := a.limiters[clientIP]
	if tracker != nil && now.Before(tracker.lockedUntil) {
		sec := int(tracker.lockedUntil.Sub(now).Seconds())
		if sec < 1 {
			sec = 1
		}
		return nil, sec, ErrRateLimited
	}

	if !verifyPassword(password, a.creds) {
		if tracker == nil {
			// 防止攻击者用伪造大量 IP 撑爆内存
			if len(a.limiters) >= 1024 {
				a.pruneLimitersLocked(now)
			}
			tracker = &failTracker{}
			a.limiters[clientIP] = tracker
		}
		cutoff := now.Add(-rateLimitWindow)
		kept := tracker.failures[:0]
		for _, ts := range tracker.failures {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		kept = append(kept, now)
		tracker.failures = kept
		if len(tracker.failures) >= rateLimitMaxFails {
			tracker.lockedUntil = now.Add(rateLimitLockAfter)
			tracker.failures = nil
			return nil, int(rateLimitLockAfter.Seconds()), ErrRateLimited
		}
		return nil, 0, ErrInvalidCredentials
	}

	// 登录成功清除失败计数
	delete(a.limiters, clientIP)
	s, err := a.createSessionLocked(clientIP, ttl, now)
	if err != nil {
		return nil, 0, err
	}
	return s, 0, nil
}

// CreateSession 直接为已验证上下文创建新会话（例如首次初始化或修改密码后自动保持登录）。
func (a *AuthManager) CreateSession(clientIP string, ttl time.Duration) (*sessionEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.createSessionLocked(clientIP, ttl, time.Now().UTC())
}

func (a *AuthManager) createSessionLocked(clientIP string, ttl time.Duration, now time.Time) (*sessionEntry, error) {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	// 先清理过期会话
	for k, v := range a.sessions {
		if now.After(v.ExpiresAt) {
			delete(a.sessions, k)
		}
	}
	// 达到会话上限时淘汰最早创建的会话
	if len(a.sessions) >= maxActiveSessions {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range a.sessions {
			if oldestKey == "" || v.CreatedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.CreatedAt
			}
		}
		if oldestKey != "" {
			delete(a.sessions, oldestKey)
		}
	}

	tok, err := randomHex(32)
	if err != nil {
		return nil, err
	}
	csrf, err := randomHex(32)
	if err != nil {
		return nil, err
	}
	s := &sessionEntry{
		Token:     tok,
		CSRFToken: csrf,
		ClientIP:  clientIP,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	a.sessions[tok] = s
	cp := *s
	return &cp, nil
}

// ValidateSession 校验并滑动续期 Session，返回会话副本。
func (a *AuthManager) ValidateSession(token string, ttl time.Duration) (*sessionEntry, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, false
	}
	now := time.Now().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()

	s, ok := a.sessions[token]
	if !ok {
		return nil, false
	}
	if now.After(s.ExpiresAt) {
		delete(a.sessions, token)
		return nil, false
	}
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	s.ExpiresAt = now.Add(ttl)
	cp := *s
	return &cp, true
}

// Logout 注销指定会话。
func (a *AuthManager) Logout(token string) {
	a.mu.Lock()
	delete(a.sessions, token)
	a.mu.Unlock()
}

func (a *AuthManager) pruneLimitersLocked(now time.Time) {
	cutoff := now.Add(-rateLimitWindow)
	for ip, tr := range a.limiters {
		if now.After(tr.lockedUntil) && (len(tr.failures) == 0 || tr.failures[len(tr.failures)-1].Before(cutoff)) {
			delete(a.limiters, ip)
		}
	}
}

func (a *AuthManager) saveCredsLocked(creds *storedCredentials) error {
	if a.authFilePath == "" {
		return nil
	}
	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(a.authFilePath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create auth dir %q: %w", dir, err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".auth-*.json.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, a.authFilePath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func hashPassword(password string) (*storedCredentials, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	dk, err := scrypt.Key([]byte(password), salt, scryptN, scryptR, scryptP, scryptKeyLen)
	if err != nil {
		return nil, err
	}
	return &storedCredentials{
		Algorithm: "scrypt-32768-8-1",
		Salt:      base64.StdEncoding.EncodeToString(salt),
		Hash:      base64.StdEncoding.EncodeToString(dk),
		UpdatedAt: time.Now().UTC(),
	}, nil
}

func verifyPassword(password string, creds *storedCredentials) bool {
	if creds == nil {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(creds.Salt)
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := base64.StdEncoding.DecodeString(creds.Hash)
	if err != nil || len(expected) == 0 {
		return false
	}
	actual, err := scrypt.Key([]byte(password), salt, scryptN, scryptR, scryptP, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
