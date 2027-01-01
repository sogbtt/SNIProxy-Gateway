package policy

import (
	"net/netip"
	"sync"
	"testing"
)

func TestEngine_UninitializedFailClosed(t *testing.T) {
	e := NewEngine()
	dec := e.Evaluate(netip.MustParseAddr("192.168.1.99"), "github.com")
	if dec.Allowed || dec.Reason != ReasonPolicyUninitialized {
		t.Fatalf("uninitialized engine must deny with policy_uninitialized, got %+v", dec)
	}
	if ok, reason := e.CheckDestinationIP(netip.MustParseAddr("93.184.216.34")); ok || reason != ReasonPolicyUninitialized {
		t.Fatalf("uninitialized CheckDestinationIP must deny, got ok=%v reason=%s", ok, reason)
	}
}

func TestEngine_EmptyWhitelistsFailClosed(t *testing.T) {
	e := NewEngine()

	// 1. 空白名单（域名空、客户端空）
	if err := e.Apply(Config{}); err != nil {
		t.Fatalf("Apply empty config failed: %v", err)
	}
	dec := e.Evaluate(netip.MustParseAddr("192.168.1.99"), "github.com")
	if dec.Allowed || dec.Reason != ReasonClientEmptyWhitelist {
		t.Fatalf("expected client_whitelist_empty, got %+v", dec)
	}

	// 2. 有客户端白名单，但域名白名单为空（或全部禁用）
	if err := e.Apply(Config{
		Clients: []ClientRule{{CIDR: "192.168.1.99", Enabled: true}},
		Domains: []DomainRule{{Pattern: "github.com", MatchType: MatchExact, Enabled: false}},
	}); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	dec = e.Evaluate(netip.MustParseAddr("192.168.1.99"), "github.com")
	if dec.Allowed || dec.Reason != ReasonEmptyWhitelist {
		t.Fatalf("expected domain_whitelist_empty, got %+v", dec)
	}
}

func TestEngine_DomainExactAndWildcardBoundaries(t *testing.T) {
	e := NewEngine()
	err := e.Apply(Config{
		Clients: []ClientRule{
			{ID: "ps5", CIDR: "192.168.1.99", Name: "PS5", Enabled: true},
			{ID: "v6", CIDR: "fd00:1::/64", Name: "LANv6", Enabled: true},
		},
		Domains: []DomainRule{
			{ID: "gh-apex", Pattern: "github.com", MatchType: MatchExact, Enabled: true},
			{ID: "gh-sub", Pattern: "*.github.com", MatchType: MatchWildcard, Enabled: true},
			{ID: "cdn-apex", Pattern: "*.githubusercontent.com", MatchType: MatchWildcard, IncludeApex: true, Enabled: true},
			{ID: "disabled", Pattern: "disabled.example.com", MatchType: MatchExact, Enabled: false},
		},
	})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	ps5 := netip.MustParseAddr("192.168.1.99")
	ps5Mapped := netip.MustParseAddr("::ffff:192.168.1.99")
	other := netip.MustParseAddr("192.168.1.100")

	cases := []struct {
		name    string
		client  netip.Addr
		domain  string
		wantOK  bool
		wantRsn Reason
	}{
		{"exact match", ps5, "github.com", true, ReasonAllowed},
		{"exact match uppercase trailing dot", ps5, "GITHUB.COM.", true, ReasonAllowed},
		{"exact match via IPv4-mapped IPv6 client", ps5Mapped, "github.com", true, ReasonAllowed},
		{"wildcard single label", ps5, "api.github.com", true, ReasonAllowed},
		{"wildcard multi label", ps5, "a.b.api.github.com", true, ReasonAllowed},
		{"wildcard boundary bypass prefix", ps5, "evil-github.com", false, ReasonDomainNotWhitelisted},
		{"wildcard boundary bypass suffix", ps5, "github.com.evil.org", false, ReasonDomainNotWhitelisted},
		{"wildcard boundary bypass lookalike", ps5, "notgithub.com", false, ReasonDomainNotWhitelisted},
		{"wildcard with include_apex matches apex", ps5, "githubusercontent.com", true, ReasonAllowed},
		{"wildcard with include_apex matches sub", ps5, "raw.githubusercontent.com", true, ReasonAllowed},
		{"disabled rule denied", ps5, "disabled.example.com", false, ReasonDomainNotWhitelisted},
		{"unauthorized client denied even for whitelisted domain", other, "github.com", false, ReasonClientNotAllowed},
		{"IPv6 authorized client", netip.MustParseAddr("fd00:1::99"), "api.github.com", true, ReasonAllowed},
		{"IP literal rejected as domain", ps5, "93.184.216.34", false, ReasonInvalidDomain},
		{"single label rejected", ps5, "localhost", false, ReasonInvalidDomain},
		{"double dot rejected", ps5, "api..github.com", false, ReasonInvalidDomain},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := e.Evaluate(tc.client, tc.domain)
			if got.Allowed != tc.wantOK || got.Reason != tc.wantRsn {
				t.Errorf("Evaluate(%s, %q) = (allowed=%v, reason=%s), want (allowed=%v, reason=%s)",
					tc.client, tc.domain, got.Allowed, got.Reason, tc.wantOK, tc.wantRsn)
			}
		})
	}
}

func TestEngine_DestinationIPProtection(t *testing.T) {
	e := NewEngine()
	if err := e.Apply(Config{
		GatewayIPv4: "192.168.1.53",
		GatewayIPv6: "fd00::53",
		SelfIPs:     []netip.Addr{netip.MustParseAddr("198.51.100.53")},
	}); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	blocked := []string{
		"127.0.0.1",
		"127.0.1.1",
		"::1",
		"::ffff:127.0.0.1",
		"0.0.0.0",
		"::",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"192.168.1.53",
		"::ffff:192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"224.0.0.1",
		"255.255.255.255",
		"fc00::1",
		"fd00::53",
		"fe80::1",
		"ff02::1",
		"198.51.100.53",
	}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if ok, _ := e.CheckDestinationIP(ip); ok {
			t.Errorf("expected destination IP %s to be blocked, but was allowed", s)
		}
	}

	allowed := []string{
		"93.184.216.34",
		"140.82.121.4",
		"1.1.1.1",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		ip := netip.MustParseAddr(s)
		if ok, reason := e.CheckDestinationIP(ip); !ok {
			t.Errorf("expected public IP %s to be allowed, got reason=%s", s, reason)
		}
	}
}

func TestEngine_InvalidReloadPreservesPreviousSnapshot(t *testing.T) {
	e := NewEngine()
	valid := Config{
		Clients: []ClientRule{{CIDR: "192.168.1.99", Enabled: true}},
		Domains: []DomainRule{{Pattern: "allowed.example.com", MatchType: MatchExact, Enabled: true}},
	}
	if err := e.Apply(valid); err != nil {
		t.Fatalf("initial Apply failed: %v", err)
	}

	// 尝试热更新非法规则（不能扩大权限，也不能破坏现有有效快照）
	badConfigs := []Config{
		{
			Clients: []ClientRule{{CIDR: "192.168.1.99", Enabled: true}},
			Domains: []DomainRule{{Pattern: "bad.*.example.com", MatchType: MatchWildcard, Enabled: true}},
		},
		{
			Clients: []ClientRule{{CIDR: "not-an-ip", Enabled: true}},
			Domains: []DomainRule{{Pattern: "allowed.example.com", MatchType: MatchExact, Enabled: true}},
		},
		{
			Clients: []ClientRule{{CIDR: "192.168.1.99", Enabled: true}},
			Domains: []DomainRule{{Pattern: "*.example.com", MatchType: MatchExact, Enabled: true}},
		},
	}
	for i, bad := range badConfigs {
		if err := e.Apply(bad); err == nil {
			t.Fatalf("case %d: expected error for invalid config, got nil", i)
		}
	}

	ps5 := netip.MustParseAddr("192.168.1.99")
	if dec := e.Evaluate(ps5, "allowed.example.com"); !dec.Allowed {
		t.Fatalf("previous allowed domain should remain allowed after failed reload: %+v", dec)
	}
	if dec := e.Evaluate(ps5, "blocked.example.com"); dec.Allowed {
		t.Fatalf("non-whitelisted domain must remain denied after failed reload: %+v", dec)
	}
}

func TestEngine_ConcurrentReloadNoTemporaryAllow(t *testing.T) {
	e := NewEngine()
	cfgA := Config{
		Clients: []ClientRule{{CIDR: "192.168.1.99", Enabled: true}},
		Domains: []DomainRule{{Pattern: "alpha.example.com", MatchType: MatchExact, Enabled: true}},
	}
	cfgB := Config{
		Clients: []ClientRule{{CIDR: "192.168.1.99", Enabled: true}},
		Domains: []DomainRule{{Pattern: "beta.example.com", MatchType: MatchExact, Enabled: true}},
	}
	if err := e.Apply(cfgA); err != nil {
		t.Fatalf("Apply cfgA failed: %v", err)
	}

	ps5 := netip.MustParseAddr("192.168.1.99")
	var wg sync.WaitGroup
	stop := make(chan struct{})

	// 并发读者持续校验未授权域名绝对不会被临时放行
	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if dec := e.Evaluate(ps5, "never-allowed.example.com"); dec.Allowed {
						t.Errorf("temporary allow detected for non-whitelisted domain!")
						return
					}
					if dec := e.Evaluate(netip.MustParseAddr("192.168.1.200"), "alpha.example.com"); dec.Allowed {
						t.Errorf("temporary allow detected for unauthorized client!")
						return
					}
				}
			}
		}()
	}

	// 并发热更新交替切换有效配置与非法配置
	for i := 0; i < 200; i++ {
		switch i % 3 {
		case 0:
			_ = e.Apply(cfgA)
		case 1:
			_ = e.Apply(cfgB)
		case 2:
			_ = e.Apply(Config{
				Clients: []ClientRule{{CIDR: "invalid", Enabled: true}},
			})
		}
	}
	close(stop)
	wg.Wait()
}
