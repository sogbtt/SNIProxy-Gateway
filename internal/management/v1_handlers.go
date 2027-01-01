package management

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mosajjal/sniproxy/v2/internal/gateway"
	"github.com/mosajjal/sniproxy/v2/internal/policy"
	"github.com/mosajjal/sniproxy/v2/internal/subscription"
)

// --- 辅助：冲突检测与黑名单阻断 ---

func (s *Server) blacklistSourcesForDomain(normDomain string) []policy.RuleSource {
	snap := s.gw.PolicyEngine().LoadSnapshot()
	if snap == nil {
		return nil
	}
	return snap.CheckBlacklist(normDomain)
}

func (s *Server) rejectIfBlacklisted(w http.ResponseWriter, normDomain string) bool {
	hits := s.blacklistSourcesForDomain(normDomain)
	if len(hits) == 0 {
		return false
	}
	var srcLabels []string
	for _, h := range hits {
		srcLabels = append(srcLabels, fmt.Sprintf("%s（%s）", h.Pattern, h.SourceName))
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error":       fmt.Sprintf("域名 %s 命中生效黑名单，禁止直接加白。请先解除以下黑名单规则：%s", normDomain, strings.Join(srcLabels, "、")),
		"blacklisted": true,
		"sources":     hits,
	})
	return true
}

func (s *Server) findOverriddenWhitelist(cfg *gateway.Config) []map[string]any {
	snap := s.gw.PolicyEngine().LoadSnapshot()
	if snap == nil || cfg == nil {
		return nil
	}
	var out []map[string]any
	for _, d := range cfg.Domains {
		if !d.Enabled {
			continue
		}
		cf := snap.CheckWhitelistRuleConflict(d)
		if cf.OverriddenByBlacklist {
			out = append(out, map[string]any{
				"id":            d.ID,
				"pattern":       d.Pattern,
				"match_type":    d.MatchType,
				"full_override": cf.FullOverride,
				"blacklist":     cf.BlacklistRules,
			})
		}
	}
	return out
}

// --- 2b. 待授权域名（日常权限决策入口）---

func (s *Server) handlePendingDomains(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	q := r.URL.Query()
	items := s.gw.LogStore().PendingDomains(q.Get("keyword"), q.Get("client_ip"), q.Get("protocol"))
	// 再次防御性过滤已命中当前黑名单或白名单的记录
	snap := s.gw.PolicyEngine().LoadSnapshot()
	cfg := s.gw.Config()
	filtered := make([]map[string]any, 0, len(items))
	for _, it := range items {
		if snap != nil && len(snap.CheckBlacklist(it.Domain)) > 0 {
			continue
		}
		if isDomainAlreadyEnabled(cfg, it.Domain) {
			continue
		}
		if cfg != nil && cfg.LocalConnectivityCheck.NintendoSwitch.Enabled && gateway.IsNintendoCheckDomain(it.Domain) {
			continue
		}
		filtered = append(filtered, map[string]any{
			"domain":         it.Domain,
			"clients":        it.Clients,
			"protocols":      it.Protocols,
			"count":          it.Count,
			"first_seen":     it.FirstSeen,
			"last_seen":      it.LastSeen,
			"last_client_ip": it.LastClientIP,
			"last_protocol":  it.LastProtocol,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": filtered,
		"total": len(filtered),
	})
}

func (s *Server) handlePendingWhitelist(w http.ResponseWriter, r *http.Request) {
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
		writeJSONError(w, http.StatusBadRequest, "域名不合法："+err.Error())
		return
	}
	// 后端强制拦截：命中任何生效黑名单（本地或订阅）禁止一键加白！
	if s.rejectIfBlacklisted(w, norm) {
		return
	}

	group := strings.TrimSpace(req.Group)
	if group == "" {
		group = "待授权放行"
	}
	note := strings.TrimSpace(req.Note)
	if note == "" {
		note = "从待授权页面精确加白"
	}

	var rule policy.DomainRule
	_, err = s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
		for i, d := range cur.Domains {
			if strings.EqualFold(d.Pattern, norm) && d.MatchType == policy.MatchExact {
				cur.Domains[i].Enabled = true
				rule = cur.Domains[i]
				return cur, nil
			}
		}
		rule = policy.DomainRule{
			ID:        newRuleID("dom"),
			Pattern:   norm,
			MatchType: policy.MatchExact, // 严格精确匹配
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
		"message": fmt.Sprintf("已将 %s 精确加入白名单并从待授权移除", norm),
	})
}

func (s *Server) handlePendingBlacklist(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	var req struct {
		Domain string `json:"domain"`
		Note   string `json:"note"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	norm, err := policy.NormalizeDomain(req.Domain)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "域名不合法："+err.Error())
		return
	}
	note := strings.TrimSpace(req.Note)
	if note == "" {
		note = "从待授权页面加入本地黑名单"
	}

	var rule policy.BlacklistRule
	_, err = s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
		for i, b := range cur.Blacklist {
			if strings.EqualFold(b.Pattern, norm) && b.MatchType == policy.MatchExact {
				cur.Blacklist[i].Enabled = true
				rule = cur.Blacklist[i]
				return cur, nil
			}
		}
		rule = policy.BlacklistRule{
			ID:        newRuleID("blk"),
			Pattern:   norm,
			MatchType: policy.MatchExact,
			Enabled:   true,
			Note:      note,
		}
		cur.Blacklist = append(cur.Blacklist, rule)
		return cur, nil
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.gw.LogStore().ResolvePending(norm)
	conflicts := s.findOverriddenWhitelist(s.gw.Config())
	writeJSON(w, http.StatusCreated, map[string]any{
		"item":                 rule,
		"overridden_whitelist": conflicts,
		"message":              fmt.Sprintf("已将 %s 加入本地黑名单并从待授权移除", norm),
	})
}

// --- 3b. 域名黑名单（本地规则）---

type blacklistRuleView struct {
	policy.BlacklistRule
	HitCount  int64      `json:"hit_count"`
	LastHitAt *time.Time `json:"last_hit_at,omitempty"`
}

func (s *Server) handleBlacklist(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := s.gw.Config()
		kw := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("keyword")))
		enabledFilter := strings.TrimSpace(r.URL.Query().Get("enabled"))
		store := s.gw.LogStore()

		items := make([]blacklistRuleView, 0, len(cfg.Blacklist))
		for _, b := range cfg.Blacklist {
			if enabledFilter == "true" && !b.Enabled {
				continue
			}
			if enabledFilter == "false" && b.Enabled {
				continue
			}
			if kw != "" && !strings.Contains(strings.ToLower(b.Pattern), kw) && !strings.Contains(strings.ToLower(b.Note), kw) {
				continue
			}
			mt := b.MatchType
			if mt == "" {
				if strings.HasPrefix(b.Pattern, "*.") {
					mt = policy.MatchWildcard
				} else {
					mt = policy.MatchExact
				}
			}
			hits, lastAt := store.LookupRuleHit("local", string(mt), b.Pattern)
			v := blacklistRuleView{
				BlacklistRule: b,
				HitCount:      hits,
			}
			v.SourceID = "local"
			v.SourceName = "本地规则"
			v.MatchType = mt
			if !lastAt.IsZero() {
				tCopy := lastAt
				v.LastHitAt = &tCopy
			}
			items = append(items, v)
		}
		aggHits := store.BlacklistHits(kw, 100)
		writeJSON(w, http.StatusOK, map[string]any{
			"items":           items,
			"total":           len(cfg.Blacklist),
			"aggregated_hits": aggHits,
		})

	case http.MethodPost:
		var req policy.BlacklistRule
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		mt, norm, err := policy.NormalizeRulePattern(req.Pattern, req.MatchType)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "黑名单规则不合法："+err.Error())
			return
		}
		req.Pattern = norm
		req.MatchType = mt
		req.Note = strings.TrimSpace(req.Note)
		if req.ID == "" {
			req.ID = newRuleID("blk")
		}

		var created policy.BlacklistRule
		_, err = s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
			for _, existing := range cur.Blacklist {
				if strings.EqualFold(existing.Pattern, req.Pattern) && existing.MatchType == req.MatchType {
					return nil, fmt.Errorf("已存在相同黑名单规则：%s（%s）", req.Pattern, req.MatchType)
				}
			}
			cur.Blacklist = append(cur.Blacklist, req)
			created = req
			return cur, nil
		})
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.gw.LogStore().ResolvePending(norm)
		conflicts := s.findOverriddenWhitelist(s.gw.Config())
		msg := fmt.Sprintf("已添加黑名单规则 %s", created.Pattern)
		if len(conflicts) > 0 {
			msg += fmt.Sprintf("（注意：有 %d 条白名单规则被黑名单覆盖，已保留原白名单配置并停止放行）", len(conflicts))
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"item":                 created,
			"overridden_whitelist": conflicts,
			"message":              msg,
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (s *Server) handleBlacklistByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/blacklist/"))
	if id == "" || strings.Contains(id, "/") {
		writeJSONError(w, http.StatusBadRequest, "无效的黑名单规则 ID")
		return
	}

	beforeConflicts := s.findOverriddenWhitelist(s.gw.Config())
	switch r.Method {
	case http.MethodPut:
		var req policy.BlacklistRule
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		mt, norm, err := policy.NormalizeRulePattern(req.Pattern, req.MatchType)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "黑名单规则不合法："+err.Error())
			return
		}
		req.ID = id
		req.Pattern = norm
		req.MatchType = mt
		req.Note = strings.TrimSpace(req.Note)

		var updated policy.BlacklistRule
		_, err = s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
			found := -1
			for i, b := range cur.Blacklist {
				if b.ID == id {
					found = i
					continue
				}
				if strings.EqualFold(b.Pattern, req.Pattern) && b.MatchType == req.MatchType {
					return nil, fmt.Errorf("已存在重复黑名单规则：%s", req.Pattern)
				}
			}
			if found < 0 {
				return nil, fmt.Errorf("未找到黑名单规则 %q", id)
			}
			cur.Blacklist[found] = req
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
		afterConflicts := s.findOverriddenWhitelist(s.gw.Config())
		reactivated := diffReactivatedWhitelist(beforeConflicts, afterConflicts)
		msg := fmt.Sprintf("已更新黑名单规则 %s", updated.Pattern)
		if len(reactivated) > 0 {
			msg += fmt.Sprintf("（提示：解除限制后，已有白名单 %s 可能重新生效）", strings.Join(reactivated, "、"))
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"item":                  updated,
			"overridden_whitelist":  afterConflicts,
			"reactivated_whitelist": reactivated,
			"message":               msg,
		})

	case http.MethodDelete:
		_, err := s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
			idx := -1
			for i, b := range cur.Blacklist {
				if b.ID == id {
					idx = i
					break
				}
			}
			if idx < 0 {
				return nil, fmt.Errorf("未找到黑名单规则 %q", id)
			}
			cur.Blacklist = append(cur.Blacklist[:idx], cur.Blacklist[idx+1:]...)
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
		afterConflicts := s.findOverriddenWhitelist(s.gw.Config())
		reactivated := diffReactivatedWhitelist(beforeConflicts, afterConflicts)
		msg := "已删除黑名单规则"
		if len(reactivated) > 0 {
			msg += fmt.Sprintf("（提示：解除黑名单后，已有白名单 %s 可能重新生效）", strings.Join(reactivated, "、"))
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"deleted":               id,
			"reactivated_whitelist": reactivated,
			"message":               msg,
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func diffReactivatedWhitelist(before, after []map[string]any) []string {
	afterSet := make(map[string]struct{}, len(after))
	for _, a := range after {
		if id, ok := a["id"].(string); ok {
			afterSet[id] = struct{}{}
		}
	}
	var out []string
	for _, b := range before {
		id, _ := b["id"].(string)
		pat, _ := b["pattern"].(string)
		if _, stillBlocked := afterSet[id]; !stillBlocked && pat != "" {
			out = append(out, pat)
		}
	}
	return out
}

func (s *Server) handleBlacklistBatchDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := decodeJSONBody(r, &req); err != nil || len(req.IDs) == 0 {
		writeJSONError(w, http.StatusBadRequest, "请提供要删除的规则 ID 列表")
		return
	}
	delSet := make(map[string]struct{}, len(req.IDs))
	for _, id := range req.IDs {
		delSet[strings.TrimSpace(id)] = struct{}{}
	}
	beforeConflicts := s.findOverriddenWhitelist(s.gw.Config())
	deleted := 0
	_, err := s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
		kept := make([]policy.BlacklistRule, 0, len(cur.Blacklist))
		for _, b := range cur.Blacklist {
			if _, drop := delSet[b.ID]; drop {
				deleted++
				continue
			}
			kept = append(kept, b)
		}
		cur.Blacklist = kept
		return cur, nil
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	afterConflicts := s.findOverriddenWhitelist(s.gw.Config())
	reactivated := diffReactivatedWhitelist(beforeConflicts, afterConflicts)
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":               deleted,
		"reactivated_whitelist": reactivated,
		"message":               fmt.Sprintf("已批量删除 %d 条黑名单规则", deleted),
	})
}

func (s *Server) handleBlacklistImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	var req struct {
		Text string `json:"text"`
		Note string `json:"note"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "导入格式错误")
		return
	}
	parsed, err := subscription.ParseRuleList([]byte(req.Text), "local", "本地规则", 50000)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "解析黑名单失败："+err.Error())
		return
	}

	var added, skipped int
	_, err = s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
		seen := make(map[string]struct{}, len(cur.Blacklist))
		for _, b := range cur.Blacklist {
			mt := b.MatchType
			if mt == "" {
				if strings.HasPrefix(b.Pattern, "*.") {
					mt = policy.MatchWildcard
				} else {
					mt = policy.MatchExact
				}
			}
			seen[strings.ToLower(b.Pattern)+"|"+string(mt)] = struct{}{}
		}
		for _, item := range parsed.Rules {
			key := item.Pattern + "|" + string(item.MatchType)
			if _, dup := seen[key]; dup {
				skipped++
				continue
			}
			seen[key] = struct{}{}
			cur.Blacklist = append(cur.Blacklist, policy.BlacklistRule{
				ID:        newRuleID("blk"),
				Pattern:   item.Pattern,
				MatchType: item.MatchType,
				Enabled:   true,
				Note:      strings.TrimSpace(req.Note),
			})
			added++
		}
		return cur, nil
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	conflicts := s.findOverriddenWhitelist(s.gw.Config())
	writeJSON(w, http.StatusOK, map[string]any{
		"added":                added,
		"skipped":              skipped,
		"invalid_count":        len(parsed.InvalidLines),
		"invalid_samples":      parsed.InvalidLines,
		"overridden_whitelist": conflicts,
		"total":                len(s.gw.Config().Blacklist),
	})
}

func (s *Server) handleBlacklistExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	cfg := s.gw.Config()
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "json" {
		w.Header().Set("Content-Disposition", `attachment; filename="sniproxy-blacklist.json"`)
		writeJSON(w, http.StatusOK, cfg.Blacklist)
		return
	}
	var sb strings.Builder
	sb.WriteString("# SNIProxy-Gateway local blacklist\n")
	for _, b := range cfg.Blacklist {
		if !b.Enabled {
			continue
		}
		if b.Note != "" {
			sb.WriteString(fmt.Sprintf("%s # %s\n", b.Pattern, b.Note))
		} else {
			sb.WriteString(b.Pattern + "\n")
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="sniproxy-blacklist.txt"`)
	_, _ = w.Write([]byte(sb.String()))
}

// --- 3c. 远程黑名单订阅 ---

func (s *Server) handleSubscriptions(w http.ResponseWriter, r *http.Request) {
	subMgr := s.gw.SubscriptionManager()
	if subMgr == nil {
		writeJSONError(w, http.StatusInternalServerError, "订阅管理器未初始化")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"items":         subMgr.ListViews(),
			"corrupt_names": subMgr.HasCorruptEnabledCache(),
		})

	case http.MethodPost:
		var req subscription.SourceConfig
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "订阅参数格式错误")
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		req.URL = strings.TrimSpace(req.URL)
		req.Description = strings.TrimSpace(req.Description)
		if req.UpdateInterval == "" {
			req.UpdateInterval = subscription.DefaultInterval
		}
		if req.ID == "" {
			req.ID = newRuleID("sub")
		}
		if _, err := subMgr.ValidateURL(req.URL); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		_, err := s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
			cur.Subscriptions = append(cur.Subscriptions, req)
			return cur, nil
		})
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}

		// 若新建即启用，立即尝试首次拉取（失败时明确显示未生效，绝不隐瞒）
		var view subscription.SourceView
		var fetchErr string
		if req.Enabled {
			v, rErr := subMgr.Refresh(r.Context(), req.ID, false)
			view = v
			if rErr != nil {
				fetchErr = rErr.Error()
			}
		} else {
			for _, v := range subMgr.ListViews() {
				if v.SourceConfig.ID == req.ID {
					view = v
					break
				}
			}
		}
		msg := "订阅已添加并立即拉取生效"
		if !req.Enabled {
			msg = "订阅已保存（当前未启用）"
		} else if fetchErr != "" {
			msg = "订阅已保存，但首次拉取失败（当前未生效）：" + fetchErr
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"item":                 view,
			"fetch_error":          fetchErr,
			"overridden_whitelist": s.findOverriddenWhitelist(s.gw.Config()),
			"message":              msg,
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (s *Server) handleSubscriptionByID(w http.ResponseWriter, r *http.Request) {
	subMgr := s.gw.SubscriptionManager()
	if subMgr == nil {
		writeJSONError(w, http.StatusInternalServerError, "订阅管理器未初始化")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/subscriptions/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	id := strings.TrimSpace(parts[0])
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "无效的订阅 ID")
		return
	}

	// 子动作：/refresh 或 /reject-shrink
	if len(parts) == 2 && r.Method == http.MethodPost {
		switch parts[1] {
		case "refresh":
			var req struct {
				ConfirmShrink bool `json:"confirm_shrink"`
			}
			_ = decodeJSONBody(r, &req)
			view, err := subMgr.Refresh(r.Context(), id, req.ConfirmShrink)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]any{
					"error": err.Error(),
					"item":  view,
				})
				return
			}
			msg := fmt.Sprintf("订阅已更新，当前有效规则 %d 条", view.RuleCount)
			if view.PendingShrink {
				msg = view.PendingShrinkMsg
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"item":                 view,
				"overridden_whitelist": s.findOverriddenWhitelist(s.gw.Config()),
				"message":              msg,
			})
			return
		case "reject-shrink":
			if err := subMgr.RejectPendingShrink(id); err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "已保留旧规则，忽略异常缩减的更新"})
			return
		default:
			writeJSONError(w, http.StatusNotFound, "未知操作")
			return
		}
	}

	switch r.Method {
	case http.MethodPut:
		var req subscription.SourceConfig
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "订阅参数格式错误")
			return
		}
		req.ID = id
		req.Name = strings.TrimSpace(req.Name)
		req.URL = strings.TrimSpace(req.URL)
		req.Description = strings.TrimSpace(req.Description)
		if req.UpdateInterval == "" {
			req.UpdateInterval = subscription.DefaultInterval
		}

		_, err := s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
			orig := cur.Clone()
			idx := -1
			for i, item := range cur.Subscriptions {
				if item.ID == id {
					idx = i
					break
				}
			}
			if idx < 0 {
				return nil, fmt.Errorf("未找到订阅源 %q", id)
			}
			cur.Subscriptions[idx] = req
			// 自动还原脱敏 URL 中的原有凭据
			if err := gateway.RestoreRedactedSecrets(cur, orig); err != nil {
				return nil, err
			}
			if _, err := subMgr.ValidateURL(cur.Subscriptions[idx].URL); err != nil {
				return nil, err
			}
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
		writeJSON(w, http.StatusOK, map[string]any{
			"items":                subMgr.ListViews(),
			"overridden_whitelist": s.findOverriddenWhitelist(s.gw.Config()),
			"message":              "订阅设置已保存",
		})

	case http.MethodDelete:
		beforeConflicts := s.findOverriddenWhitelist(s.gw.Config())
		_, err := s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
			idx := -1
			for i, item := range cur.Subscriptions {
				if item.ID == id {
					idx = i
					break
				}
			}
			if idx < 0 {
				return nil, fmt.Errorf("未找到订阅源 %q", id)
			}
			cur.Subscriptions = append(cur.Subscriptions[:idx], cur.Subscriptions[idx+1:]...)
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
		afterConflicts := s.findOverriddenWhitelist(s.gw.Config())
		reactivated := diffReactivatedWhitelist(beforeConflicts, afterConflicts)
		msg := "已删除订阅源及其缓存"
		if len(reactivated) > 0 {
			msg += fmt.Sprintf("（提示：解除订阅后，已有白名单 %s 可能重新生效）", strings.Join(reactivated, "、"))
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"deleted":               id,
			"reactivated_whitelist": reactivated,
			"message":               msg,
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

// --- 5b. 本地网络检测（Nintendo Switch / Switch 2）---

func (s *Server) handleConnectivity(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		st := s.gw.ConnectivityStatus()
		gwIP := st.TargetIPv4
		if gwIP == "" {
			gwIP = "192.168.1.53"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": st,
			"external_commands": map[string]string{
				"powershell_dns":  fmt.Sprintf("nslookup ctest.cdn.nintendo.net %s", gwIP),
				"powershell_http": fmt.Sprintf("curl.exe -i --resolve ctest.cdn.nintendo.net:80:%s http://ctest.cdn.nintendo.net/", gwIP),
				"linux_dns":       fmt.Sprintf("dig @%s ctest.cdn.nintendo.net A", gwIP),
				"linux_http":      fmt.Sprintf("curl -i --resolve ctest.cdn.nintendo.net:80:%s http://ctest.cdn.nintendo.net/", gwIP),
			},
		})

	case http.MethodPut:
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "请求参数格式错误")
			return
		}
		_, err := s.gw.MutateAndPersist(func(cur *gateway.Config) (*gateway.Config, error) {
			cur.LocalConnectivityCheck.NintendoSwitch.Enabled = req.Enabled
			return cur, nil
		})
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		msg := "已关闭 Nintendo Switch / Switch 2 本地网络检测（恢复原有域名策略）"
		if req.Enabled {
			msg = "已启用 Nintendo Switch / Switch 2 本地网络检测（仅限三个精确检测域名的本地 DNS/HTTP 响应）"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  s.gw.ConnectivityStatus(),
			"message": msg,
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (s *Server) handleConnectivitySelfTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	res := s.gw.RunConnectivitySelfTest()
	writeJSON(w, http.StatusOK, res)
}
