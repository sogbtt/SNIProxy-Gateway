package management

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mosajjal/sniproxy/v2/internal/gateway"
	"github.com/mosajjal/sniproxy/v2/internal/logging"
	"github.com/mosajjal/sniproxy/v2/internal/policy"
	"github.com/mosajjal/sniproxy/v2/web"
	"github.com/rs/zerolog"
)

const (
	// UpstreamProjectVersion 记录当前二次开发对应的上游基线版本。
	UpstreamProjectVersion = "v2.5.0"
	// UpstreamProjectCommit 记录当前二次开发对应的上游基线提交 SHA。
	UpstreamProjectCommit = "c82caf725283a61778db840fe19c0c2938f9e98d"
)

// BuildInfo 携带版本与构建元数据，展示在系统设置页面。
type BuildInfo struct {
	Version         string `json:"version"`
	Commit          string `json:"commit"`
	UpstreamRepo    string `json:"upstream_repo"`
	UpstreamVersion string `json:"upstream_version"`
	UpstreamCommit  string `json:"upstream_commit"`
}

// Options 配置管理后台服务。
type Options struct {
	Gateway      *gateway.Gateway
	AuthFile     string
	InitPassword string
	BuildInfo    BuildInfo
	Logger       zerolog.Logger
}

// Server 提供独立的轻量级中文 Web 管理后台与安全 REST API。
type Server struct {
	gw        *gateway.Gateway
	auth      *AuthManager
	sysMon    *SystemMonitor
	buildInfo BuildInfo
	logger    zerolog.Logger
	handler   http.Handler
}

// NewServer 初始化管理后台服务与静态文件路由。
func NewServer(opts Options) (*Server, error) {
	if opts.Gateway == nil {
		return nil, errors.New("management server requires non-nil gateway")
	}
	cfg := opts.Gateway.Config()
	if cfg == nil {
		return nil, errors.New("gateway config is nil")
	}

	authFile := strings.TrimSpace(opts.AuthFile)
	if authFile == "" {
		authFile = strings.TrimSpace(cfg.Management.AuthFile)
	}
	if authFile == "" && opts.Gateway.ConfigPath() != "" {
		authFile = filepath.Join(filepath.Dir(opts.Gateway.ConfigPath()), "auth.json")
	}

	authMgr, err := NewAuthManager(authFile, opts.InitPassword)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize management auth: %w", err)
	}

	bi := opts.BuildInfo
	if bi.Version == "" {
		bi.Version = "v0.1.0-test"
	}
	if bi.UpstreamRepo == "" {
		bi.UpstreamRepo = "https://github.com/mosajjal/sniproxy"
	}
	if bi.UpstreamVersion == "" {
		bi.UpstreamVersion = UpstreamProjectVersion
	}
	if bi.UpstreamCommit == "" {
		bi.UpstreamCommit = UpstreamProjectCommit
	}

	s := &Server{
		gw:        opts.Gateway,
		auth:      authMgr,
		sysMon:    NewSystemMonitor(),
		buildInfo: bi,
		logger:    opts.Logger.With().Str("service", "management").Logger(),
	}
	s.handler = s.buildHandler()
	return s, nil
}

// Handler 返回完整受保护的 HTTP Handler（供独立监听与自动化测试复用）。
func (s *Server) Handler() http.Handler {
	return s.handler
}

// StartMonitor 启动真实系统 CPU 后台采样。
func (s *Server) StartMonitor(ctx context.Context) {
	s.sysMon.Start(ctx)
}

// ListenAndServe 在独立地址启动管理后台 HTTP 服务并随 ctx 优雅关闭。
func (s *Server) ListenAndServe(ctx context.Context, bindAddr string) error {
	s.StartMonitor(ctx)
	httpSrv := &http.Server{
		Addr:              bindAddr,
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	errCh := make(chan error, 1)
	go func() {
		s.logger.Info().Str("bind", bindAddr).Msg("starting SNIProxy-Gateway web management server")
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	// 认证接口
	mux.HandleFunc("/api/v1/auth/status", s.handleAuthStatus)
	mux.HandleFunc("/api/v1/auth/setup", s.handleAuthSetup)
	mux.HandleFunc("/api/v1/auth/login", s.handleAuthLogin)
	mux.HandleFunc("/api/v1/auth/logout", s.requireAuth(true, s.handleAuthLogout))
	mux.HandleFunc("/api/v1/auth/password", s.requireAuth(true, s.handleAuthPassword))

	// 1. 运行概览
	mux.HandleFunc("/api/v1/overview", s.requireAuth(false, s.handleOverview))

	// 1b. 待授权域名（日常访问决策入口）
	mux.HandleFunc("/api/v1/pending", s.requireAuth(false, s.handlePendingDomains))
	mux.HandleFunc("/api/v1/pending/whitelist", s.requireAuth(true, s.handlePendingWhitelist))
	mux.HandleFunc("/api/v1/pending/blacklist", s.requireAuth(true, s.handlePendingBlacklist))

	// 2. 域名白名单
	mux.HandleFunc("/api/v1/domains", s.requireAuth(true, s.handleDomains))
	mux.HandleFunc("/api/v1/domains/import", s.requireAuth(true, s.handleDomainsImport))
	mux.HandleFunc("/api/v1/domains/export", s.requireAuth(false, s.handleDomainsExport))
	mux.HandleFunc("/api/v1/domains/", s.requireAuth(true, s.handleDomainByID))

	// 2b. 域名黑名单与远程订阅
	mux.HandleFunc("/api/v1/blacklist", s.requireAuth(true, s.handleBlacklist))
	mux.HandleFunc("/api/v1/blacklist/batch-delete", s.requireAuth(true, s.handleBlacklistBatchDelete))
	mux.HandleFunc("/api/v1/blacklist/import", s.requireAuth(true, s.handleBlacklistImport))
	mux.HandleFunc("/api/v1/blacklist/export", s.requireAuth(false, s.handleBlacklistExport))
	mux.HandleFunc("/api/v1/blacklist/", s.requireAuth(true, s.handleBlacklistByID))
	mux.HandleFunc("/api/v1/subscriptions", s.requireAuth(true, s.handleSubscriptions))
	mux.HandleFunc("/api/v1/subscriptions/", s.requireAuth(true, s.handleSubscriptionByID))

	// 3. 访问日志（重点功能）
	mux.HandleFunc("/api/v1/logs", s.requireAuth(true, s.handleLogs))
	mux.HandleFunc("/api/v1/logs/whitelist", s.requireAuth(true, s.handleLogsQuickWhitelist))

	// 4. 客户端管理
	mux.HandleFunc("/api/v1/clients", s.requireAuth(true, s.handleClients))
	mux.HandleFunc("/api/v1/clients/", s.requireAuth(true, s.handleClientByID))

	// 5. 系统设置、本地网络检测与备份恢复
	mux.HandleFunc("/api/v1/settings", s.requireAuth(true, s.handleSettings))
	mux.HandleFunc("/api/v1/connectivity", s.requireAuth(true, s.handleConnectivity))
	mux.HandleFunc("/api/v1/connectivity/selftest", s.requireAuth(true, s.handleConnectivitySelfTest))
	mux.HandleFunc("/api/v1/backup/export", s.requireAuth(false, s.handleBackupExport))
	mux.HandleFunc("/api/v1/backup/restore", s.requireAuth(true, s.handleBackupRestore))

	// 单二进制内嵌静态前端资源（零外部 CDN/字体/脚本）
	staticSub, err := fs.Sub(web.Assets, ".")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(staticSub))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSONError(w, http.StatusNotFound, "接口不存在")
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			data, err := web.Assets.ReadFile("index.html")
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "前端页面加载失败")
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(data)
			return
		}
		fileServer.ServeHTTP(w, r)
	})

	return s.securityMiddleware(mux)
}

// securityMiddleware 在所有路由前强制执行受信任管理来源 IP 校验与安全响应头。
// 管理来源控制独立于代理客户端 clients 白名单，避免受限设备（如 PS5）访问管理界面。
func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'")

		clientIP, err := policy.ParseClientIPString(r.RemoteAddr)
		if err != nil || !s.isTrustedAdminIP(clientIP) {
			s.logger.Warn().Str("remote_addr", r.RemoteAddr).Str("path", r.URL.Path).Msg("blocked untrusted management access")
			writeJSONError(w, http.StatusForbidden, "当前设备 IP 不在受信任的管理访问白名单中")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isTrustedAdminIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	cfg := s.gw.Config()
	if cfg == nil || len(cfg.Management.AllowedCIDRs) == 0 {
		return false
	}
	ip = ip.Unmap()
	for _, raw := range cfg.Management.AllowedCIDRs {
		p, err := gateway.ParseManagementCIDR(raw)
		if err == nil && p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) sessionTTL() time.Duration {
	cfg := s.gw.Config()
	if cfg != nil && cfg.Management.SessionTTLHours > 0 {
		return time.Duration(cfg.Management.SessionTTLHours) * time.Hour
	}
	return 12 * time.Hour
}

func (s *Server) currentSession(r *http.Request) (*sessionEntry, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie == nil {
		return nil, false
	}
	return s.auth.ValidateSession(cookie.Value, s.sessionTTL())
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
		MaxAge:   int(s.sessionTTL().Seconds()),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
		MaxAge:   -1,
	})
}

func (s *Server) requireAuth(checkCSRFOnWrite bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.auth.IsInitialized() {
			writeJSONError(w, http.StatusUnauthorized, "管理员密码尚未初始化，请先完成首次密码设置")
			return
		}
		sess, ok := s.currentSession(r)
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "登录已过期或未认证，请重新登录")
			return
		}
		if checkCSRFOnWrite && isWriteMethod(r.Method) {
			hdr := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
			if hdr == "" || hdr != sess.CSRFToken {
				writeJSONError(w, http.StatusForbidden, "CSRF 安全令牌校验失败，请刷新页面后重试")
				return
			}
		}
		next(w, r)
	}
}

func isWriteMethod(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete
}

// --- 认证处理器 ---

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	initialized := s.auth.IsInitialized()
	sess, authed := s.currentSession(r)
	resp := map[string]any{
		"initialized":   initialized,
		"authenticated": initialized && authed,
		"build":         s.buildInfo,
	}
	if initialized && authed && sess != nil {
		resp["csrf_token"] = sess.CSRFToken
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if err := s.auth.SetupInitialPassword(req.Password); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrAlreadyInitialized) {
			status = http.StatusConflict
		}
		writeJSONError(w, status, err.Error())
		return
	}
	clientIP, _ := policy.ParseClientIPString(r.RemoteAddr)
	sess, err := s.auth.CreateSession(clientIP.String(), s.sessionTTL())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "会话创建失败")
		return
	}
	s.setSessionCookie(w, r, sess.Token)
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized":   true,
		"authenticated": true,
		"csrf_token":    sess.CSRFToken,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	clientIP, _ := policy.ParseClientIPString(r.RemoteAddr)
	sess, retryAfter, err := s.auth.Login(clientIP.String(), req.Password, s.sessionTTL())
	if err != nil {
		switch {
		case errors.Is(err, ErrAuthNotInitialized):
			writeJSONError(w, http.StatusPreconditionRequired, err.Error())
		case errors.Is(err, ErrRateLimited):
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":               err.Error(),
				"retry_after_seconds": retryAfter,
			})
		default:
			writeJSONError(w, http.StatusUnauthorized, err.Error())
		}
		return
	}
	s.setSessionCookie(w, r, sess.Token)
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"csrf_token":    sess.CSRFToken,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c != nil {
		s.auth.Logout(c.Value)
	}
	s.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if err := s.auth.ChangePassword(req.OldPassword, req.NewPassword); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrInvalidCredentials) {
			status = http.StatusUnauthorized
		}
		writeJSONError(w, status, err.Error())
		return
	}
	clientIP, _ := policy.ParseClientIPString(r.RemoteAddr)
	sess, err := s.auth.CreateSession(clientIP.String(), s.sessionTTL())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "新会话签发失败")
		return
	}
	s.setSessionCookie(w, r, sess.Token)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"csrf_token": sess.CSRFToken,
		"message":    "管理员密码已更新，其他终端会话已自动失效",
	})
}

// --- 1. 运行概览 ---

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	st := s.gw.StatsSnapshot()
	cfg := s.gw.Config()
	sys := s.sysMon.Snapshot()

	recentAll := s.gw.LogStore().Query(logging.Filter{HideBlacklist: true, Limit: 15})
	recentDenied := s.gw.LogStore().Query(logging.Filter{Action: policy.ActionDeny, HideBlacklist: true, Limit: 15})

	proxyAllowed := st.HTTPAllowed + st.HTTPSAllowed
	proxyDenied := st.HTTPPolicyDenied + st.HTTPSPolicyDenied
	upstreamFailed := st.HTTPUpstreamFailed + st.HTTPSUpstreamFailed

	var corruptSubs []string
	if sm := s.gw.SubscriptionManager(); sm != nil {
		corruptSubs = sm.HasCorruptEnabledCache()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "running",
		"mode":            cfg.Mode,
		"gateway_ipv4":    cfg.Network.GatewayIPv4,
		"gateway_ipv6":    cfg.Network.GatewayIPv6,
		"ip_mode":         cfg.Network.IPMode,
		"upstream_dns":    gateway.RedactURL(cfg.Network.UpstreamDNS),
		"stats":           st,
		"summary": map[string]any{
			"dns_requests":      st.DNSRequests,
			"dns_allowed":       st.DNSAllowed,
			"dns_denied":        st.DNSDenied,
			"proxy_allowed":     proxyAllowed,
			"proxy_denied":      proxyDenied,
			"upstream_failed":   upstreamFailed,
			"active_conns":      st.ActiveTotalConns,
			"pending_count":     st.PendingDomainCount,
			"blacklist_blocked": st.BlacklistBlocked,
			"local_responses":   st.LocalResponses,
		},
		"corrupt_subscriptions": corruptSubs,
		"system":                sys,
		"recent_logs":           s.decorateLogs(recentAll, cfg),
		"recent_denied":         s.decorateLogs(recentDenied, cfg),
		"build":                 s.buildInfo,
	})
}

// --- 2. 域名白名单 ---

func (s *Server) handleDomains(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := s.gw.Config()
		kw := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("keyword")))
		groupFilter := strings.TrimSpace(r.URL.Query().Get("group"))
		enabledFilter := strings.TrimSpace(r.URL.Query().Get("enabled"))

		snap := s.gw.PolicyEngine().LoadSnapshot()
		groupSet := make(map[string]struct{})
		items := make([]map[string]any, 0, len(cfg.Domains))
		for _, d := range cfg.Domains {
			if strings.TrimSpace(d.Group) != "" {
				groupSet[d.Group] = struct{}{}
			}
			if groupFilter != "" && d.Group != groupFilter {
				continue
			}
			if enabledFilter == "true" && !d.Enabled {
				continue
			}
			if enabledFilter == "false" && d.Enabled {
				continue
			}
			if kw != "" {
				if !strings.Contains(strings.ToLower(d.Pattern), kw) &&
					!strings.Contains(strings.ToLower(d.Group), kw) &&
					!strings.Contains(strings.ToLower(d.Note), kw) {
					continue
				}
			}
			var conflict policy.ConflictInfo
			if snap != nil && d.Enabled {
				conflict = snap.CheckWhitelistRuleConflict(d)
			}
			items = append(items, map[string]any{
				"id":                      d.ID,
				"pattern":                 d.Pattern,
				"match_type":              d.MatchType,
				"include_apex":            d.IncludeApex,
				"enabled":                 d.Enabled,
				"group":                   d.Group,
				"note":                    d.Note,
				"overridden_by_blacklist": conflict.OverriddenByBlacklist,
				"full_override":           conflict.FullOverride,
				"blacklist_rules":         conflict.BlacklistRules,
			})
		}
		groups := make([]string, 0, len(groupSet))
		for g := range groupSet {
			groups = append(groups, g)
		}
		sort.Strings(groups)
		writeJSON(w, http.StatusOK, map[string]any{
			"items":  items,
			"total":  len(cfg.Domains),
			"groups": groups,
		})

	case http.MethodPost:
		var req policy.DomainRule
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		req.Pattern = strings.ToLower(strings.TrimSpace(req.Pattern))
		req.Group = strings.TrimSpace(req.Group)
		req.Note = strings.TrimSpace(req.Note)
		if req.MatchType == "" {
			if strings.HasPrefix(req.Pattern, "*.") {
				req.MatchType = policy.MatchWildcard
			} else {
				req.MatchType = policy.MatchExact
			}
		}
		if req.ID == "" {
			req.ID = newRuleID("dom")
		}
		if req.Enabled && req.MatchType == policy.MatchExact {
			if norm, nErr := policy.NormalizeDomain(req.Pattern); nErr == nil {
				if s.rejectIfBlacklisted(w, norm) {
					return
				}
			}
		}

		var created policy.DomainRule
		_, err := s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
			for _, existing := range cur.Domains {
				if strings.EqualFold(existing.Pattern, req.Pattern) && existing.MatchType == req.MatchType {
					return nil, fmt.Errorf("已存在相同规则：%s（%s）", req.Pattern, req.MatchType)
				}
			}
			cur.Domains = append(cur.Domains, req)
			created = req
			return cur, nil
		})
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"item": created})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (s *Server) handleDomainByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/domains/")
	id = strings.TrimSpace(id)
	if id == "" || strings.Contains(id, "/") {
		writeJSONError(w, http.StatusBadRequest, "无效的规则 ID")
		return
	}

	switch r.Method {
	case http.MethodPut:
		var req policy.DomainRule
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		req.ID = id
		req.Pattern = strings.ToLower(strings.TrimSpace(req.Pattern))
		req.Group = strings.TrimSpace(req.Group)
		req.Note = strings.TrimSpace(req.Note)
		if req.MatchType == "" {
			if strings.HasPrefix(req.Pattern, "*.") {
				req.MatchType = policy.MatchWildcard
			} else {
				req.MatchType = policy.MatchExact
			}
		}

		var updated policy.DomainRule
		_, err := s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
			found := -1
			for i, d := range cur.Domains {
				if d.ID == id {
					found = i
					continue
				}
				if strings.EqualFold(d.Pattern, req.Pattern) && d.MatchType == req.MatchType {
					return nil, fmt.Errorf("已存在重复规则：%s", req.Pattern)
				}
			}
			if found < 0 {
				return nil, fmt.Errorf("未找到域名规则 %q", id)
			}
			cur.Domains[found] = req
			updated = req
			return cur, nil
		})
		if err != nil {
			status := http.StatusBadRequest
			if strings.Contains(err.Error(), "未找到") {
				status = http.StatusNotFound
			}
			writeJSONError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"item": updated})

	case http.MethodDelete:
		_, err := s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
			idx := -1
			for i, d := range cur.Domains {
				if d.ID == id {
					idx = i
					break
				}
			}
			if idx < 0 {
				return nil, fmt.Errorf("未找到域名规则 %q", id)
			}
			cur.Domains = append(cur.Domains[:idx], cur.Domains[idx+1:]...)
			return cur, nil
		})
		if err != nil {
			status := http.StatusBadRequest
			if strings.Contains(err.Error(), "未找到") {
				status = http.StatusNotFound
			}
			writeJSONError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (s *Server) handleDomainsImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	var req struct {
		Text    string              `json:"text"`
		Items   []policy.DomainRule `json:"items"`
		Group   string              `json:"group"`
		Replace bool                `json:"replace"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "导入格式错误")
		return
	}

	parsed := append([]policy.DomainRule(nil), req.Items...)
	if strings.TrimSpace(req.Text) != "" {
		// 支持 JSON 数组或按行文本（每行支持：domain 或 pattern,match_type,group,note）
		trimmed := strings.TrimSpace(req.Text)
		if strings.HasPrefix(trimmed, "[") {
			var jsonItems []policy.DomainRule
			if err := json.Unmarshal([]byte(trimmed), &jsonItems); err != nil {
				writeJSONError(w, http.StatusBadRequest, "JSON 批量导入解析失败："+err.Error())
				return
			}
			parsed = append(parsed, jsonItems...)
		} else {
			for _, rawLine := range strings.Split(trimmed, "\n") {
				line := strings.TrimSpace(rawLine)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				parts := strings.Split(line, ",")
				pat := strings.ToLower(strings.TrimSpace(parts[0]))
				mt := policy.MatchExact
				if strings.HasPrefix(pat, "*.") {
					mt = policy.MatchWildcard
				}
				grp := strings.TrimSpace(req.Group)
				note := ""
				if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
					mt = policy.MatchType(strings.ToLower(strings.TrimSpace(parts[1])))
				}
				if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
					grp = strings.TrimSpace(parts[2])
				}
				if len(parts) >= 4 {
					note = strings.TrimSpace(strings.Join(parts[3:], ","))
				}
				parsed = append(parsed, policy.DomainRule{
					ID:        newRuleID("dom"),
					Pattern:   pat,
					MatchType: mt,
					Enabled:   true,
					Group:     grp,
					Note:      note,
				})
			}
		}
	}

	if len(parsed) == 0 {
		writeJSONError(w, http.StatusBadRequest, "未解析到任何有效域名规则")
		return
	}

	var added, skipped int
	_, err := s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
		base := cur.Domains
		if req.Replace {
			base = nil
		}
		seen := make(map[string]struct{}, len(base))
		for _, d := range base {
			seen[strings.ToLower(d.Pattern)+"|"+string(d.MatchType)] = struct{}{}
		}
		for _, item := range parsed {
			item.Pattern = strings.ToLower(strings.TrimSpace(item.Pattern))
			if item.MatchType == "" {
				if strings.HasPrefix(item.Pattern, "*.") {
					item.MatchType = policy.MatchWildcard
				} else {
					item.MatchType = policy.MatchExact
				}
			}
			if item.ID == "" {
				item.ID = newRuleID("dom")
			}
			key := item.Pattern + "|" + string(item.MatchType)
			if _, dup := seen[key]; dup {
				skipped++
				continue
			}
			seen[key] = struct{}{}
			base = append(base, item)
			added++
		}
		cur.Domains = base
		return cur, nil
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "导入校验失败："+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"added":   added,
		"skipped": skipped,
		"total":   len(s.gw.Config().Domains),
	})
}

func (s *Server) handleDomainsExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	cfg := s.gw.Config()
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "txt" || format == "csv" {
		var sb strings.Builder
		sb.WriteString("# pattern,match_type,group,note\n")
		for _, d := range cfg.Domains {
			sb.WriteString(fmt.Sprintf("%s,%s,%s,%s\n", d.Pattern, d.MatchType, d.Group, d.Note))
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="sniproxy-domains.txt"`)
		_, _ = w.Write([]byte(sb.String()))
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="sniproxy-domains.json"`)
	writeJSON(w, http.StatusOK, cfg.Domains)
}

// --- 3. 访问日志（重点功能）---

type decoratedAccessEntry struct {
	logging.AccessEntry
	Category           string `json:"category"`
	ReasonText         string `json:"reason_text"`
	CanQuickWhitelist  bool   `json:"can_quick_whitelist"`
	AlreadyWhitelisted bool   `json:"already_whitelisted"`
	IsBlacklisted      bool   `json:"is_blacklisted"`
}

type decoratedAggregatedEntry struct {
	logging.AggregatedDomainEntry
	LastReasonText     string `json:"last_reason_text"`
	AlreadyWhitelisted bool   `json:"already_whitelisted"`
	IsBlacklisted      bool   `json:"is_blacklisted"`
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query()
		limit := 200
		if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
			if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 {
				if n > 2000 {
					n = 2000
				}
				limit = n
			}
		}
		category := strings.ToLower(strings.TrimSpace(q.Get("category")))
		hideBlacklist := true
		if rawHide := strings.TrimSpace(q.Get("hide_blacklist")); rawHide != "" {
			hideBlacklist = !strings.EqualFold(rawHide, "false")
		}
		if category == "blacklisted" {
			hideBlacklist = false
		}
		filter := logging.Filter{
			Protocol:      q.Get("protocol"),
			Category:      category,
			HideBlacklist: hideBlacklist,
			ClientIP:      q.Get("client_ip"),
			Domain:        q.Get("domain"),
			Keyword:       q.Get("keyword"),
			Limit:         limit,
		}
		if strings.EqualFold(q.Get("only_denied"), "true") {
			filter.Action = policy.ActionDeny
		}

		cfg := s.gw.Config()
		snap := s.gw.PolicyEngine().LoadSnapshot()
		if strings.EqualFold(q.Get("aggregate"), "true") {
			agg := s.gw.LogStore().QueryAggregated(filter)
			out := make([]decoratedAggregatedEntry, 0, len(agg))
			for _, item := range agg {
				already := isDomainAlreadyEnabled(cfg, item.Domain)
				isBlk := item.LastReason == policy.ReasonBlacklisted || (snap != nil && len(snap.CheckBlacklist(item.Domain)) > 0)
				canQuick := item.CanQuickWhitelist && !already && !isBlk
				entry := item
				entry.CanQuickWhitelist = canQuick
				out = append(out, decoratedAggregatedEntry{
					AggregatedDomainEntry: entry,
					LastReasonText:        reasonLabelZH(item.LastReason),
					AlreadyWhitelisted:    already,
					IsBlacklisted:         isBlk,
				})
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"aggregated": true,
				"items":      out,
				"total_logs": s.gw.LogStore().Count(),
			})
			return
		}

		entries := s.gw.LogStore().Query(filter)
		writeJSON(w, http.StatusOK, map[string]any{
			"aggregated": false,
			"items":      s.decorateLogs(entries, cfg),
			"total_logs": s.gw.LogStore().Count(),
		})

	case http.MethodDelete:
		if err := s.gw.LogStore().Clear(); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "清空日志失败："+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

// handleLogsQuickWhitelist 对因域名未授权被拒绝的日志记录执行一键加白：
// 严格锁定为精确匹配（MatchExact），禁止自动扩大为通配符授权范围。
func (s *Server) handleLogsQuickWhitelist(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	var req struct {
		Domain string `json:"domain"`
		Group  string `json:"group"`
		Note   string `json:"note"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	norm, err := policy.NormalizeDomain(req.Domain)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "域名不合法，无法加入白名单："+err.Error())
		return
	}
	// 后端强制校验：命中黑名单的域名严禁一键加白，必须先解除黑名单规则！
	if s.rejectIfBlacklisted(w, norm) {
		return
	}
	group := strings.TrimSpace(req.Group)
	if group == "" {
		group = "日志加白"
	}
	note := strings.TrimSpace(req.Note)
	if note == "" {
		note = "从访问日志一键精确加白"
	}

	var rule policy.DomainRule
	_, err = s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
		for i, d := range cur.Domains {
			if strings.EqualFold(d.Pattern, norm) && d.MatchType == policy.MatchExact {
				if d.Enabled {
					return nil, fmt.Errorf("域名 %s 已在精确白名单中且已启用", norm)
				}
				// 已存在同精确规则但处于禁用状态，直接重新启用
				cur.Domains[i].Enabled = true
				rule = cur.Domains[i]
				return cur, nil
			}
		}
		rule = policy.DomainRule{
			ID:        newRuleID("dom"),
			Pattern:   norm,
			MatchType: policy.MatchExact, // 强制精确匹配，绝不自动扩大授权范围
			Enabled:   true,
			Group:     group,
			Note:      note,
		}
		cur.Domains = append(cur.Domains, rule)
		return cur, nil
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.gw.LogStore().ResolvePending(norm)
	writeJSON(w, http.StatusCreated, map[string]any{
		"item":    rule,
		"message": fmt.Sprintf("已将 %s 按精确匹配加入白名单并即时生效", norm),
	})
}

func (s *Server) decorateLogs(entries []logging.AccessEntry, cfg *gateway.Config) []decoratedAccessEntry {
	snap := s.gw.PolicyEngine().LoadSnapshot()
	out := make([]decoratedAccessEntry, 0, len(entries))
	for _, e := range entries {
		already := isDomainAlreadyEnabled(cfg, e.Domain)
		norm, normErr := policy.NormalizeDomain(e.Domain)
		isBlk := e.Reason == policy.ReasonBlacklisted || (snap != nil && normErr == nil && len(snap.CheckBlacklist(norm)) > 0)
		canQuick := false
		if !already && !isBlk && (e.Reason == policy.ReasonDomainNotWhitelisted || e.Reason == policy.ReasonEmptyWhitelist) {
			if normErr == nil {
				canQuick = true
			}
		}
		out = append(out, decoratedAccessEntry{
			AccessEntry:        e,
			Category:           logging.CategoryOf(e),
			ReasonText:         reasonLabelZH(e.Reason),
			CanQuickWhitelist:  canQuick,
			AlreadyWhitelisted: already,
			IsBlacklisted:      isBlk,
		})
	}
	return out
}

func isDomainAlreadyEnabled(cfg *gateway.Config, rawDomain string) bool {
	if cfg == nil {
		return false
	}
	norm, err := policy.NormalizeDomain(rawDomain)
	if err != nil {
		return false
	}
	for _, d := range cfg.Domains {
		if !d.Enabled {
			continue
		}
		pat := strings.ToLower(strings.TrimSpace(d.Pattern))
		if d.MatchType == policy.MatchExact && pat == norm {
			return true
		}
		if d.MatchType == policy.MatchWildcard && strings.HasPrefix(pat, "*.") {
			base := strings.TrimPrefix(pat, "*.")
			if strings.HasSuffix(norm, "."+base) || (d.IncludeApex && norm == base) {
				return true
			}
		}
	}
	return false
}

// --- 4. 客户端管理 ---

type clientRuleView struct {
	policy.ClientRule
	LastSeen        *time.Time `json:"last_seen,omitempty"`
	TotalRequests   int64      `json:"total_requests"`
	AllowedRequests int64      `json:"allowed_requests"`
	DeniedRequests  int64      `json:"denied_requests"`
	DNSRequests     int64      `json:"dns_requests"`
	HTTPRequests    int64      `json:"http_requests"`
	HTTPSRequests   int64      `json:"https_requests"`
}

func (s *Server) handleClients(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := s.gw.Config()
		activities := s.gw.LogStore().ClientActivities()
		views := make([]clientRuleView, 0, len(cfg.Clients))

		for _, c := range cfg.Clients {
			v := clientRuleView{ClientRule: c}
			if prefix, err := gateway.ParseManagementCIDR(c.CIDR); err == nil {
				var latest time.Time
				for ipStr, act := range activities {
					if ip, err := netip.ParseAddr(ipStr); err == nil && prefix.Contains(ip.Unmap()) {
						v.TotalRequests += act.TotalRequests
						v.AllowedRequests += act.AllowedRequests
						v.DeniedRequests += act.DeniedRequests
						v.DNSRequests += act.DNSRequests
						v.HTTPRequests += act.HTTPRequests
						v.HTTPSRequests += act.HTTPSRequests
						if act.LastSeen.After(latest) {
							latest = act.LastSeen
						}
					}
				}
				if !latest.IsZero() {
					tCopy := latest
					v.LastSeen = &tCopy
				}
			}
			views = append(views, v)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"items": views,
			"total": len(views),
		})

	case http.MethodPost:
		var req policy.ClientRule
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		req.CIDR = strings.TrimSpace(req.CIDR)
		req.Name = strings.TrimSpace(req.Name)
		req.Note = strings.TrimSpace(req.Note)
		if req.ID == "" {
			req.ID = newRuleID("cli")
		}
		var created policy.ClientRule
		_, err := s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
			for _, existing := range cur.Clients {
				if strings.EqualFold(existing.CIDR, req.CIDR) {
					return nil, fmt.Errorf("已存在相同客户端地址：%s", req.CIDR)
				}
			}
			cur.Clients = append(cur.Clients, req)
			created = req
			return cur, nil
		})
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"item": created})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (s *Server) handleClientByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/clients/")
	id = strings.TrimSpace(id)
	if id == "" || strings.Contains(id, "/") {
		writeJSONError(w, http.StatusBadRequest, "无效的客户端 ID")
		return
	}

	switch r.Method {
	case http.MethodPut:
		var req policy.ClientRule
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		req.ID = id
		req.CIDR = strings.TrimSpace(req.CIDR)
		req.Name = strings.TrimSpace(req.Name)
		req.Note = strings.TrimSpace(req.Note)

		var updated policy.ClientRule
		_, err := s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
			idx := -1
			for i, c := range cur.Clients {
				if c.ID == id {
					idx = i
					continue
				}
				if strings.EqualFold(c.CIDR, req.CIDR) {
					return nil, fmt.Errorf("已存在相同客户端地址：%s", req.CIDR)
				}
			}
			if idx < 0 {
				return nil, fmt.Errorf("未找到客户端 %q", id)
			}
			cur.Clients[idx] = req
			updated = req
			return cur, nil
		})
		if err != nil {
			status := http.StatusBadRequest
			if strings.Contains(err.Error(), "未找到") {
				status = http.StatusNotFound
			}
			writeJSONError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"item": updated})

	case http.MethodDelete:
		_, err := s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
			idx := -1
			for i, c := range cur.Clients {
				if c.ID == id {
					idx = i
					break
				}
			}
			if idx < 0 {
				return nil, fmt.Errorf("未找到客户端 %q", id)
			}
			cur.Clients = append(cur.Clients[:idx], cur.Clients[idx+1:]...)
			return cur, nil
		})
		if err != nil {
			status := http.StatusBadRequest
			if strings.Contains(err.Error(), "未找到") {
				status = http.StatusNotFound
			}
			writeJSONError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

// --- 5. 系统设置与备份恢复 ---

type settingsUpdatePayload struct {
	UpstreamDNS           string   `json:"upstream_dns"`
	UpstreamSOCKS5        string   `json:"upstream_socks5"`
	UpstreamDNSOverSOCKS5 bool     `json:"upstream_dns_over_socks5"`
	IPMode                string   `json:"ip_mode"`
	GatewayIPv4           string   `json:"gateway_ipv4"`
	GatewayIPv6           string   `json:"gateway_ipv6"`
	RejectRcode           string   `json:"reject_rcode"`
	AnswerTTL             uint32   `json:"answer_ttl"`
	SuppressQUICDNS       bool     `json:"suppress_quic_dns"`
	LogLevel              string   `json:"log_level"`
	RetentionDays         int      `json:"retention_days"`
	MaxEntries            int      `json:"max_entries"`
	MaxFileMB             int      `json:"max_file_mb"`
	AccessLogFile         string   `json:"access_log_file"`
	ManagementBind        string   `json:"management_bind"`
	ManagementAllowed     []string `json:"management_allowed_cidrs"`
	SessionTTLHours       int      `json:"session_ttl_hours"`
	ConfirmRestartSave    bool     `json:"confirm_restart_save"`
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := gateway.RedactConfig(s.gw.Config())
		st := s.gw.StatsSnapshot()
		writeJSON(w, http.StatusOK, map[string]any{
			"network":                cfg.Network,
			"dns":                    cfg.DNS,
			"logging":                cfg.Logging,
			"management":             cfg.Management,
			"restart_required":       st.RestartRequired,
			"pending_restart_fields": st.PendingRestartFields,
			"build":                  s.buildInfo,
		})

	case http.MethodPut:
		var req settingsUpdatePayload
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "设置参数格式错误")
			return
		}

		applyFields := func(cur *gateway.Config) (*gateway.Config, error) {
			orig := cur.Clone()
			cur.Network.UpstreamDNS = strings.TrimSpace(req.UpstreamDNS)
			cur.Network.UpstreamSOCKS5 = strings.TrimSpace(req.UpstreamSOCKS5)
			cur.Network.UpstreamDNSOverSOCKS5 = req.UpstreamDNSOverSOCKS5
			cur.Network.IPMode = strings.TrimSpace(req.IPMode)
			cur.Network.GatewayIPv4 = strings.TrimSpace(req.GatewayIPv4)
			cur.Network.GatewayIPv6 = strings.TrimSpace(req.GatewayIPv6)
			cur.DNS.RejectRcode = strings.TrimSpace(req.RejectRcode)
			cur.DNS.AnswerTTL = req.AnswerTTL
			suppress := req.SuppressQUICDNS
			cur.DNS.SuppressQUICDNS = &suppress
			cur.Logging.Level = strings.TrimSpace(req.LogLevel)
			cur.Logging.RetentionDays = req.RetentionDays
			if req.MaxEntries > 0 {
				cur.Logging.MaxEntries = req.MaxEntries
			}
			if req.MaxFileMB > 0 {
				cur.Logging.MaxFileMB = req.MaxFileMB
			}
			cur.Logging.AccessLogFile = strings.TrimSpace(req.AccessLogFile)
			if strings.TrimSpace(req.ManagementBind) != "" {
				cur.Management.Bind = strings.TrimSpace(req.ManagementBind)
			}
			if len(req.ManagementAllowed) > 0 {
				cur.Management.AllowedCIDRs = req.ManagementAllowed
			}
			if req.SessionTTLHours > 0 {
				cur.Management.SessionTTLHours = req.SessionTTLHours
			}
			if err := gateway.RestoreRedactedSecrets(cur, orig); err != nil {
				return nil, err
			}
			return cur, nil
		}

		// 先尝试直接热更新并落盘
		_, err := s.gw.MutateAndPersist(applyFields)
		if err != nil {
			var restartErr *gateway.RestartRequiredError
			if errors.As(err, &restartErr) {
				if !req.ConfirmRestartSave {
					writeJSON(w, http.StatusConflict, map[string]any{
						"error":            "包含需要重启容器后才能生效的配置项，请确认后保存",
						"restart_required": true,
						"fields":           restartErr.Fields,
					})
					return
				}
				fields, saveErr := s.gw.SaveForRestart(applyFields)
				if saveErr != nil {
					writeJSONError(w, http.StatusBadRequest, saveErr.Error())
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"ok":                true,
					"saved_for_restart": true,
					"restart_required":  true,
					"fields":            fields,
					"message":           "配置已安全写入磁盘，重启容器后生效（当前运行态未受影响）",
				})
				return
			}
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":               true,
			"restart_required": false,
			"message":          "系统设置已保存并即时生效",
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	yamlBytes, err := s.gw.ExportConfigYAML()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "导出配置失败："+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="sniproxy-gateway-backup.yaml"`)
	_, _ = w.Write(yamlBytes)
}

func (s *Server) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	var req struct {
		YAML               string `json:"yaml"`
		ConfirmRestartSave bool   `json:"confirm_restart_save"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "备份恢复请求格式错误")
		return
	}
	parsed, err := gateway.ParseConfigBytes([]byte(req.YAML))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "备份配置校验失败："+err.Error())
		return
	}
	// 恢复脱敏备份时自动保留当前已配置的 SOCKS5 密码与上游 DNS 凭据，防止意外清空
	existingCfg := s.gw.Config()
	if pending := s.gw.PendingRestartConfig(); pending != nil {
		gateway.CopyHotReloadableFields(pending, existingCfg)
		existingCfg = pending
	}
	if err := gateway.RestoreRedactedSecrets(parsed, existingCfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, "备份凭据还原失败："+err.Error())
		return
	}
	if err := s.gw.ApplyAndPersist(parsed); err != nil {
		var restartErr *gateway.RestartRequiredError
		if errors.As(err, &restartErr) {
			if !req.ConfirmRestartSave {
				writeJSON(w, http.StatusConflict, map[string]any{
					"error":            "导入的备份包含需重启生效的字段，请确认后写入磁盘",
					"restart_required": true,
					"fields":           restartErr.Fields,
				})
				return
			}
			fields, saveErr := s.gw.SaveForRestart(func(_ *gateway.Config) (*gateway.Config, error) {
				return parsed.Clone(), nil
			})
			if saveErr != nil {
				writeJSONError(w, http.StatusBadRequest, saveErr.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":                true,
				"saved_for_restart": true,
				"restart_required":  true,
				"fields":            fields,
				"message":           "备份配置已写入磁盘，重启容器后完全生效",
			})
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"restart_required": false,
		"message":          "配置备份已恢复并即时生效",
	})
}

func reasonLabelZH(r policy.Reason) string {
	switch r {
	case policy.ReasonAllowed:
		return "白名单放行"
	case policy.ReasonLocalProbeResponse:
		return "本地响应"
	case policy.ReasonLocalProbeRejected:
		return "本地检测拒绝"
	case policy.ReasonBlacklisted:
		return "黑名单拦截"
	case policy.ReasonPolicyUninitialized:
		return "策略未初始化"
	case policy.ReasonClientEmptyWhitelist:
		return "客户端白名单为空"
	case policy.ReasonClientNotAllowed:
		return "设备未授权"
	case policy.ReasonInvalidClientIP:
		return "客户端 IP 无效"
	case policy.ReasonEmptyWhitelist:
		return "域名白名单为空"
	case policy.ReasonDomainNotWhitelisted:
		return "域名未在白名单"
	case policy.ReasonInvalidDomain:
		return "非法域名格式"
	case policy.ReasonMissingSNI:
		return "缺少 TLS SNI"
	case policy.ReasonMissingHost:
		return "缺少 HTTP Host"
	case policy.ReasonPrivateTargetBlocked:
		return "禁止访问内网/本机目标"
	case policy.ReasonSelfTargetBlocked:
		return "禁止访问网关自身"
	case policy.ReasonUpstreamDNSFailed:
		return "上游 DNS 解析失败"
	case policy.ReasonUpstreamConnectFailed:
		return "上游服务器连接失败"
	case policy.ReasonIPv6Disabled:
		return "已禁用 IPv6 解析"
	case policy.ReasonIPv4Disabled:
		return "已禁用 IPv4 解析"
	case policy.ReasonQUICSuppressed:
		return "已抑制 QUIC/SVCB 协议"
	case policy.ReasonUnsupportedDNSQType:
		return "非 A/AAAA 记录本地拒转"
	case policy.ReasonClientHelloReadFailed:
		return "非 TLS 握手或读取失败"
	default:
		return string(r)
	}
}

func decodeJSONBody(r *http.Request, dst any) error {
	defer func() { _ = r.Body.Close() }()
	limited := io.LimitReader(r.Body, 2<<20) // 限制请求体 2 MiB，防内存滥用
	dec := json.NewDecoder(limited)
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": gateway.RedactString(message)})
}

func newRuleID(prefix string) string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}
	return prefix + "-" + hex.EncodeToString(b)
}

// Ensure net package import stays referenced if needed
var _ = net.JoinHostPort
