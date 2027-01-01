package logging

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mosajjal/sniproxy/v2/internal/policy"
)

func TestStore_RingCapacityAndQuery(t *testing.T) {
	s, err := NewStore(Options{MaxEntries: 3})
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}

	s.Record(AccessEntry{Protocol: "dns", ClientIP: "192.168.1.99", Domain: "a.com", Action: policy.ActionAllow, Reason: policy.ReasonAllowed})
	s.Record(AccessEntry{Protocol: "dns", ClientIP: "192.168.1.99", Domain: "b.com", Action: policy.ActionDeny, Reason: policy.ReasonDomainNotWhitelisted})
	s.Record(AccessEntry{Protocol: "https", ClientIP: "192.168.1.99", Domain: "c.com", Action: policy.ActionAllow, Reason: policy.ReasonAllowed})
	s.Record(AccessEntry{Protocol: "http", ClientIP: "192.168.1.88", Domain: "d.com", Action: policy.ActionDeny, Reason: policy.ReasonClientNotAllowed})

	if got := s.Count(); got != 3 {
		t.Fatalf("Count() = %d, want 3 (ring buffer must evict oldest)", got)
	}

	all := s.Query(Filter{})
	if len(all) != 3 || all[0].Domain != "d.com" || all[2].Domain != "b.com" {
		t.Fatalf("unexpected ring order: %+v", all)
	}

	denied := s.Query(Filter{Action: policy.ActionDeny})
	if len(denied) != 2 {
		t.Fatalf("expected 2 deny entries, got %d", len(denied))
	}

	byReason := s.Query(Filter{Reason: policy.ReasonClientNotAllowed})
	if len(byReason) != 1 || byReason[0].ClientIP != "192.168.1.88" {
		t.Fatalf("unexpected reason filter result: %+v", byReason)
	}

	if err := s.Clear(); err != nil {
		t.Fatalf("Clear failed: %v", err)
	}
	if s.Count() != 0 {
		t.Fatalf("expected count 0 after Clear, got %d", s.Count())
	}
}

func TestStore_FileRotationAndRetention(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.jsonl")
	s, err := NewStore(Options{
		MaxEntries:   100,
		Retention:    time.Hour,
		FilePath:     logPath,
		MaxFileBytes: 300,
	})
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	defer func() { _ = s.Close() }()

	// 写入一条过期日志
	s.Record(AccessEntry{
		Timestamp: time.Now().UTC().Add(-2 * time.Hour),
		Protocol:  "dns",
		ClientIP:  "192.168.1.99",
		Domain:    "old.example.com",
		Action:    policy.ActionDeny,
		Reason:    policy.ReasonDomainNotWhitelisted,
	})
	// 写入多条新日志触发文件滚动
	for i := 0; i < 6; i++ {
		s.Record(AccessEntry{
			Protocol: "https",
			ClientIP: "192.168.1.99",
			Domain:   "github.com",
			Action:   policy.ActionAllow,
			Reason:   policy.ReasonAllowed,
		})
	}

	got := s.Query(Filter{})
	if len(got) != 6 {
		t.Fatalf("expected expired entry to be filtered out, got %d entries", len(got))
	}

	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("expected rotated log file %s.1 to exist: %v", logPath, err)
	}
}

func TestStore_ConcurrentSafety(t *testing.T) {
	s, err := NewStore(Options{MaxEntries: 50})
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				s.Record(AccessEntry{
					Protocol: "dns",
					ClientIP: "192.168.1.99",
					Domain:   "github.com",
					Action:   policy.ActionAllow,
					Reason:   policy.ReasonAllowed,
				})
				_ = s.Query(Filter{Limit: 10})
			}
		}()
	}
	wg.Wait()
	if s.Count() != 50 {
		t.Fatalf("expected bounded count 50, got %d", s.Count())
	}
}

func TestStore_AggregatedDomainAndClientActivity(t *testing.T) {
	s, err := NewStore(Options{MaxEntries: 100})
	if err != nil {
		t.Fatal(err)
	}
	s.Record(AccessEntry{Protocol: "dns", ClientIP: "192.168.1.99", Domain: "api.sony.com", Action: policy.ActionDeny, Reason: policy.ReasonDomainNotWhitelisted})
	s.Record(AccessEntry{Protocol: "https", ClientIP: "192.168.1.99", Domain: "api.sony.com", Action: policy.ActionDeny, Reason: policy.ReasonDomainNotWhitelisted})
	s.Record(AccessEntry{Protocol: "dns", ClientIP: "192.168.1.99", Domain: "github.com", Action: policy.ActionAllow, Reason: policy.ReasonAllowed})

	agg := s.QueryAggregated(Filter{})
	if len(agg) != 2 {
		t.Fatalf("expected 2 aggregated domains, got %d", len(agg))
	}
	var sonyFound bool
	for _, item := range agg {
		if item.Domain == "api.sony.com" {
			sonyFound = true
			if item.TotalCount != 2 || item.DeniedCount != 2 || !item.CanQuickWhitelist {
				t.Fatalf("unexpected sony aggregate: %+v", item)
			}
		}
	}
	if !sonyFound {
		t.Fatal("expected api.sony.com in aggregated logs")
	}

	acts := s.ClientActivities()
	ps5, ok := acts["192.168.1.99"]
	if !ok || ps5.TotalRequests != 3 || ps5.AllowedRequests != 1 || ps5.DeniedRequests != 2 || ps5.LastSeen.IsZero() {
		t.Fatalf("unexpected client activity: %+v", ps5)
	}
}
