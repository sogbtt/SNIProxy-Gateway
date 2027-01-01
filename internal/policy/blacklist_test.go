package policy

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestPolicy_BlacklistOverridesWhitelistAndCrossWildcards(t *testing.T) {
	eng := NewEngine()
	err := eng.Apply(Config{
		GatewayIPv4: "192.168.1.53",
		Clients: []ClientRule{
			{ID: "c1", Name: "PS5", CIDR: "192.168.1.99", Enabled: true},
		},
		Domains: []DomainRule{
			{ID: "w1", Pattern: "ads.example.com", MatchType: MatchExact, Enabled: true},
			{ID: "w2", Pattern: "*.example.org", MatchType: MatchWildcard, Enabled: true},
			{ID: "w3", Pattern: "github.com", MatchType: MatchExact, Enabled: true},
			{ID: "w4", Pattern: "*.safe.net", MatchType: MatchWildcard, Enabled: true},
		},
		Blacklist: []BlacklistRule{
			// 通配符黑名单覆盖精确白名单
			{ID: "b1", Pattern: "*.example.com", MatchType: MatchWildcard, Enabled: true, SourceID: "sub-1", SourceName: "社区黑名单"},
			// 精确黑名单覆盖通配符白名单
			{ID: "b2", Pattern: "telemetry.example.org", MatchType: MatchExact, Enabled: true, SourceID: "local", SourceName: "本地规则"},
			// 多来源重复命中同一域名
			{ID: "b3", Pattern: "telemetry.example.org", MatchType: MatchExact, Enabled: true, SourceID: "sub-2", SourceName: "遥测订阅"},
			// 禁用的黑名单不应拦截
			{ID: "b4", Pattern: "github.com", MatchType: MatchExact, Enabled: false, SourceID: "local", SourceName: "本地规则"},
		},
	})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	ps5 := netip.MustParseAddr("192.168.1.99")

	// 1. 精确白名单 ads.example.com 无法绕过通配符黑名单 *.example.com
	dec := eng.Evaluate(ps5, "ads.example.com")
	if dec.Allowed || dec.Reason != ReasonBlacklisted {
		t.Fatalf("expected ads.example.com blacklisted, got %+v", dec)
	}
	if len(dec.BlacklistSources) != 1 || dec.BlacklistSources[0].SourceID != "sub-1" {
		t.Fatalf("unexpected blacklist sources: %+v", dec.BlacklistSources)
	}

	// 2. 通配符白名单 *.example.org 无法绕过精确黑名单 telemetry.example.org，且保留多来源
	dec2 := eng.Evaluate(ps5, "telemetry.example.org")
	if dec2.Allowed || dec2.Reason != ReasonBlacklisted {
		t.Fatalf("expected telemetry.example.org blacklisted, got %+v", dec2)
	}
	if len(dec2.BlacklistSources) != 2 {
		t.Fatalf("expected 2 blacklist sources preserved, got %+v", dec2.BlacklistSources)
	}

	// 3. 通配符白名单下未被拉黑的其他子域仍正常放行
	if dec3 := eng.Evaluate(ps5, "api.example.org"); !dec3.Allowed || dec3.Reason != ReasonAllowed {
		t.Fatalf("expected api.example.org allowed, got %+v", dec3)
	}

	// 4. DNS 标签边界校验：*.example.com 不误伤 evil-example.com
	if dec4 := eng.Evaluate(ps5, "evil-example.com"); dec4.Reason == ReasonBlacklisted {
		t.Fatalf("label boundary violated for evil-example.com: %+v", dec4)
	}

	// 5. 禁用的黑名单不拦截 github.com
	if dec5 := eng.Evaluate(ps5, "github.com"); !dec5.Allowed {
		t.Fatalf("disabled blacklist rule must not block github.com: %+v", dec5)
	}

	// 6. 冲突检测
	snap := eng.LoadSnapshot()
	c1 := snap.CheckWhitelistRuleConflict(DomainRule{Pattern: "ads.example.com", MatchType: MatchExact, Enabled: true})
	if !c1.OverriddenByBlacklist || !c1.FullOverride || len(c1.BlacklistRules) != 1 {
		t.Fatalf("expected full conflict for ads.example.com, got %+v", c1)
	}
	c2 := snap.CheckWhitelistRuleConflict(DomainRule{Pattern: "*.example.org", MatchType: MatchWildcard, Enabled: true})
	if !c2.OverriddenByBlacklist || c2.FullOverride || len(c2.BlacklistRules) != 2 {
		t.Fatalf("expected partial conflict for *.example.org, got %+v", c2)
	}
	c3 := snap.CheckWhitelistRuleConflict(DomainRule{Pattern: "*.safe.net", MatchType: MatchWildcard, Enabled: true})
	if c3.OverriddenByBlacklist {
		t.Fatalf("expected no conflict for *.safe.net, got %+v", c3)
	}
}

func TestPolicy_LargeScaleTriePerformance(t *testing.T) {
	const totalWildcards = 20000
	const totalExact = 30000
	blacklist := make([]BlacklistRule, 0, totalWildcards+totalExact)
	for i := 0; i < totalWildcards; i++ {
		blacklist = append(blacklist, BlacklistRule{
			ID:        fmt.Sprintf("bw-%d", i),
			Pattern:   fmt.Sprintf("*.blk%d.example.net", i),
			MatchType: MatchWildcard,
			Enabled:   true,
			SourceID:  "perf",
		})
	}
	for i := 0; i < totalExact; i++ {
		blacklist = append(blacklist, BlacklistRule{
			ID:        fmt.Sprintf("be-%d", i),
			Pattern:   fmt.Sprintf("exact-%d.tracker.invalid", i),
			MatchType: MatchExact,
			Enabled:   true,
			SourceID:  "perf",
		})
	}
	eng := NewEngine()
	err := eng.Apply(Config{
		GatewayIPv4: "192.168.1.53",
		Clients:     []ClientRule{{ID: "c1", CIDR: "192.168.1.99", Enabled: true}},
		Domains:     []DomainRule{{ID: "w1", Pattern: "github.com", MatchType: MatchExact, Enabled: true}},
		Blacklist:   blacklist,
	})
	if err != nil {
		t.Fatalf("Apply 50k rules failed: %v", err)
	}
	ps5 := netip.MustParseAddr("192.168.1.99")
	if d := eng.Evaluate(ps5, "sub.blk19999.example.net"); d.Allowed || d.Reason != ReasonBlacklisted {
		t.Fatalf("expected wildcard match on 50k trie, got %+v", d)
	}
	if d := eng.Evaluate(ps5, "exact-29999.tracker.invalid"); d.Allowed || d.Reason != ReasonBlacklisted {
		t.Fatalf("expected exact match on 50k map, got %+v", d)
	}
	if d := eng.Evaluate(ps5, "github.com"); !d.Allowed {
		t.Fatalf("expected github.com allowed on 50k rules, got %+v", d)
	}
}
