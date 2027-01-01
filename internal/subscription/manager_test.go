package subscription

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rs/zerolog"
)

func TestParser_FormatsDedupAndRejectsBadPayloads(t *testing.T) {
	raw := `
# PlayStation
  Example.COM.
example.com
*.Example.NET.
invalid..domain # bad
127.0.0.1
telemetry.example.org # inline comment
`
	res, err := ParseRuleList([]byte(raw), "sub-1", "社区规则", 1000)
	if err != nil {
		t.Fatalf("ParseRuleList failed: %v", err)
	}
	if res.ValidCount != 3 {
		t.Fatalf("expected 3 unique valid rules, got %d (%+v)", res.ValidCount, res.Rules)
	}
	if res.DuplicateCnt != 1 {
		t.Fatalf("expected 1 duplicate, got %d", res.DuplicateCnt)
	}
	if len(res.InvalidLines) != 2 {
		t.Fatalf("expected 2 invalid lines, got %+v", res.InvalidLines)
	}

	if _, err := ParseRuleList([]byte("   \n# only comment\n"), "s", "s", 100); err == nil {
		t.Fatal("expected error for empty rule file")
	}
	if _, err := ParseRuleList([]byte("<!DOCTYPE html><html><body>404 Not Found</body></html>"), "s", "s", 100); err == nil {
		t.Fatal("expected error for HTML payload")
	}
}

func TestManager_FetchCacheSafetyShrinkAndRestart(t *testing.T) {
	dir := t.TempDir()
	var mode atomic.Int32 // 0=25 rules, 1=empty, 2=html, 3=shrink(5 rules), 4=500 error
	var updates atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			var sb strings.Builder
			for i := 0; i < 25; i++ {
				fmt.Fprintf(&sb, "ads-%d.example.com\n", i)
			}
			_, _ = w.Write([]byte(sb.String()))
		case 1:
			_, _ = w.Write([]byte("   \n# empty\n"))
		case 2:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><body>error</body></html>"))
		case 3:
			for i := 0; i < 5; i++ {
				_, _ = fmt.Fprintf(w, "ads-%d.example.com\n", i)
			}
		case 4:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	src := SourceConfig{
		ID:             "sub-a",
		Name:           "测试订阅 A",
		URL:            srv.URL + "/list.txt?token=TopSecretSubTok",
		Enabled:        true,
		UpdateInterval: "24h",
	}

	mgr, err := NewManager(Options{
		CacheDir:         dir,
		Logger:           zerolog.Nop(),
		AllowHTTPForTest: true,
		AllowPrivateTest: true,
		OnRulesUpdated:   func() { updates.Add(1) },
	}, []SourceConfig{src})
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	// 1. 正常拉取 25 条规则，URL 脱敏
	view, err := mgr.Refresh(context.Background(), "sub-a", false)
	if err != nil || view.RuleCount != 25 || !view.Active {
		t.Fatalf("initial refresh failed: view=%+v err=%v", view, err)
	}
	if strings.Contains(view.URL, "TopSecretSubTok") {
		t.Fatalf("subscription URL leaked secret token: %s", view.URL)
	}
	if len(mgr.EffectiveRules()) != 25 {
		t.Fatalf("expected 25 effective rules, got %d", len(mgr.EffectiveRules()))
	}

	// 2. 空文件与 HTML 错误页面不得覆盖有效规则
	mode.Store(1)
	if _, err := mgr.Refresh(context.Background(), "sub-a", false); err == nil {
		t.Fatal("expected error on empty subscription")
	}
	if len(mgr.EffectiveRules()) != 25 {
		t.Fatalf("empty payload overwrote old rules!")
	}
	mode.Store(2)
	if _, err := mgr.Refresh(context.Background(), "sub-a", false); err == nil {
		t.Fatal("expected error on HTML subscription")
	}
	if len(mgr.EffectiveRules()) != 25 {
		t.Fatalf("HTML payload overwrote old rules!")
	}

	// 3. 大规模规则异常缩减（25 -> 5）必须暂停覆盖并等待人工确认
	mode.Store(3)
	shrinkView, err := mgr.Refresh(context.Background(), "sub-a", false)
	if err != nil || !shrinkView.PendingShrink || shrinkView.Status != "pending_confirm" {
		t.Fatalf("expected pending_confirm shrink guard, got %+v err=%v", shrinkView, err)
	}
	if len(mgr.EffectiveRules()) != 25 {
		t.Fatalf("shrink anomaly must keep old 25 rules until confirmed!")
	}
	// 确认覆盖
	confirmView, err := mgr.Refresh(context.Background(), "sub-a", true)
	if err != nil || confirmView.RuleCount != 5 || confirmView.PendingShrink {
		t.Fatalf("confirm shrink failed: %+v err=%v", confirmView, err)
	}
	if len(mgr.EffectiveRules()) != 5 {
		t.Fatalf("expected 5 rules after confirm, got %d", len(mgr.EffectiveRules()))
	}

	// 4. 模拟容器重启 + 上游离线（500 错误）-> 仍可加载本地缓存并生效
	mode.Store(4)
	mgr2, err := NewManager(Options{
		CacheDir:         dir,
		Logger:           zerolog.Nop(),
		AllowHTTPForTest: true,
		AllowPrivateTest: true,
	}, []SourceConfig{src})
	if err != nil {
		t.Fatalf("NewManager restart failed: %v", err)
	}
	if len(mgr2.EffectiveRules()) != 5 {
		t.Fatalf("expected 5 cached rules restored on restart, got %d", len(mgr2.EffectiveRules()))
	}

	// 5. 缓存文件损坏时明确标记 corrupt
	_ = os.WriteFile(filepath.Join(dir, "sub-a.rules"), []byte("<html>broken</html>"), 0o600)
	mgr3, _ := NewManager(Options{CacheDir: dir, Logger: zerolog.Nop()}, []SourceConfig{src})
	if bad := mgr3.HasCorruptEnabledCache(); len(bad) != 1 {
		t.Fatalf("expected corrupt cache warning, got %+v", bad)
	}
}

func TestManager_URLAndRedirectSSRFProtection(t *testing.T) {
	mgr, _ := NewManager(Options{
		CacheDir: t.TempDir(),
		Logger:   zerolog.Nop(),
		SelfIPs:  []netip.Addr{netip.MustParseAddr("192.168.1.53")},
	}, nil)

	for _, bad := range []string{
		"http://example.com/rules.txt", // 非 HTTPS
		"https://127.0.0.1/rules.txt",  // 回环
		"https://192.168.1.1/list.txt", // 内网
		"https://10.0.0.1/list.txt",    // 内网
		"https://localhost/list.txt",   // localhost
		"https://192.168.1.53/list",    // 网关自身
	} {
		if _, err := mgr.ValidateURL(bad); err == nil {
			t.Fatalf("expected SSRF block for URL %q", bad)
		}
	}

	// 重定向到内网必须被 CheckRedirect 拒绝
	redirReq, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1/secret", nil)
	if err := mgr.checkRedirect(redirReq, []*http.Request{}); err == nil {
		t.Fatal("expected redirect to loopback to be blocked")
	}
}
