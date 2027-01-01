package logging

import (
	"testing"
	"time"

	"github.com/mosajjal/sniproxy/v2/internal/policy"
)

func TestStore_PendingDomainsAndBlacklistNoiseSuppression(t *testing.T) {
	store, err := NewStore(Options{MaxEntries: 100})
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	now := time.Now().UTC()

	// 1. 黑名单命中 50 次 -> 聚合计数精确为 50，但环形日志采样只写 1 条避免爆盘/挤占
	src := policy.RuleSource{SourceID: "sub-1", SourceName: "测试订阅", Pattern: "ads.example.com", MatchType: policy.MatchExact}
	for i := 0; i < 50; i++ {
		store.Record(AccessEntry{
			Timestamp: now.Add(time.Duration(i) * time.Millisecond),
			Protocol:  "dns",
			ClientIP:  "192.168.1.99",
			Domain:    "ads.example.com",
			Action:    policy.ActionDeny,
			Reason:    policy.ReasonBlacklisted,
			Sources:   []policy.RuleSource{src},
		})
	}
	if store.Count() != 1 {
		t.Fatalf("expected blacklist noise suppression to store 1 detailed entry, got %d", store.Count())
	}
	hits := store.BlacklistHits("", 10)
	if len(hits) != 1 || hits[0].HitCount != 50 {
		t.Fatalf("expected aggregated hit count 50, got %+v", hits)
	}
	ruleCount, _ := store.LookupRuleHit("sub-1", "exact", "ads.example.com")
	if ruleCount != 50 {
		t.Fatalf("expected rule hit count 50, got %d", ruleCount)
	}
	if store.PendingCount() != 0 {
		t.Fatalf("blacklisted domain must NOT enter pending list")
	}

	// 2. 其他非待授权记录（客户端拒绝 / 本地响应 / 放行 / 非法域名）不进入待授权
	for _, e := range []AccessEntry{
		{Protocol: "dns", ClientIP: "192.168.1.88", Domain: "a.com", Action: policy.ActionDeny, Reason: policy.ReasonClientNotAllowed},
		{Protocol: "http", ClientIP: "192.168.1.99", Domain: "ctest.cdn.nintendo.net", Action: policy.ActionLocal, Reason: policy.ReasonLocalProbeResponse},
		{Protocol: "https", ClientIP: "192.168.1.99", Domain: "github.com", Action: policy.ActionAllow, Reason: policy.ReasonAllowed},
		{Protocol: "https", ClientIP: "192.168.1.99", Domain: "", Action: policy.ActionDeny, Reason: policy.ReasonMissingSNI},
	} {
		store.Record(e)
	}
	if store.PendingCount() != 0 {
		t.Fatalf("non-pending entries leaked into pending list: %+v", store.PendingDomains("", "", ""))
	}

	// 3. 授权客户端请求的未知域名进入待授权并聚合
	for i := 0; i < 3; i++ {
		store.Record(AccessEntry{
			Timestamp: now.Add(time.Duration(10+i) * time.Second),
			Protocol:  "dns",
			ClientIP:  "192.168.1.99",
			Domain:    "unknown.example.org",
			Action:    policy.ActionDeny,
			Reason:    policy.ReasonDomainNotWhitelisted,
		})
	}
	pending := store.PendingDomains("", "", "")
	if len(pending) != 1 || pending[0].Domain != "unknown.example.org" || pending[0].Count != 3 {
		t.Fatalf("unexpected pending entries: %+v", pending)
	}

	// 4. 处理后立即移除，历史日志不会使其复活
	store.ResolvePending("unknown.example.org")
	if store.PendingCount() != 0 {
		t.Fatalf("resolved domain still in pending list")
	}
	if got := store.Query(Filter{Category: "pending"}); len(got) != 3 {
		t.Fatalf("historical pending logs should still exist in access log store, got %d", len(got))
	}
	if got := store.Query(Filter{HideBlacklist: true}); len(got) != 7 {
		t.Fatalf("HideBlacklist should hide blacklisted entry (expected 7, got %d)", len(got))
	}
	if got := store.Query(Filter{Category: "blacklisted"}); len(got) != 1 {
		t.Fatalf("expected 1 sampled blacklisted entry when explicitly filtered, got %d", len(got))
	}
	if got := store.Query(Filter{Category: "local"}); len(got) != 1 {
		t.Fatalf("expected 1 local response entry, got %d", len(got))
	}
}
