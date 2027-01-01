package main

import (
	"context"
	"fmt"
	"net/http"
	nethttppprof "net/http/pprof"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // 内嵌标准 IANA 时区库，确保 scratch 容器内 TZ=Asia/Shanghai 始终有效

	prometheusmetrics "github.com/deathowl/go-metrics-prometheus"
	"github.com/mosajjal/sniproxy/v2/internal/gateway"
	"github.com/mosajjal/sniproxy/v2/internal/management"
	sniproxy "github.com/mosajjal/sniproxy/v2/pkg"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rcrowley/go-metrics"
)

func resolveStrictMode(strictFlag bool, gatewayConfigFlag string) (bool, string) {
	cfgPath := strings.TrimSpace(gatewayConfigFlag)
	if cfgPath == "" {
		cfgPath = strings.TrimSpace(os.Getenv("SNIPROXY_GATEWAY_CONFIG"))
	}
	envStrict := strings.EqualFold(strings.TrimSpace(os.Getenv("SNIPROXY_GATEWAY_STRICT")), "true")
	enabled := strictFlag || envStrict || cfgPath != ""
	return enabled, cfgPath
}

// runStrictGateway 以严格白名单隔离模式启动网关。
// 遵循 Fail-Closed：任何配置缺失、解析错误、策略或上游初始化失败均返回错误并退出，
// 绝对禁止回退到原版开放模式，且禁止自动探测公网 IP。
func runStrictGateway(cfgPath string, prof string) error {
	if strings.TrimSpace(cfgPath) == "" {
		return fmt.Errorf("strict gateway mode requires --gateway-config <path> (or SNIPROXY_GATEWAY_CONFIG); refusing to start open proxy")
	}

	gw, err := gateway.NewFromFile(cfgPath, gateway.WithLogger(logger))
	if err != nil {
		return fmt.Errorf("strict gateway initialization failed (fail-closed, refusing fallback): %w", err)
	}
	defer func() {
		if closeErr := gw.Close(); closeErr != nil {
			logger.Error().Err(closeErr).Msg("failed to close gateway resources")
		}
	}()

	gwCfg := gw.Config()
	proxyCfg := gw.SNIProxyConfig()

	// 校验配置完整性（严格模式绝不探测公网 IP，直接使用配置中的局域网网关 IP）
	if err := proxyCfg.Validate(); err != nil {
		return fmt.Errorf("strict gateway proxy config validation failed: %w", err)
	}

	pStats := gw.PolicyEngine().Stats()
	logger.Info().
		Str("version", version).
		Str("commit", commit).
		Str("mode", gwCfg.Mode).
		Str("gateway_ipv4", gwCfg.Network.GatewayIPv4).
		Str("gateway_ipv6", gwCfg.Network.GatewayIPv6).
		Str("ip_mode", gwCfg.Network.IPMode).
		Str("upstream_dns", gateway.RedactURL(gwCfg.Network.UpstreamDNS)).
		Int("enabled_domains", pStats.EnabledExactCount+pStats.EnabledWildcardCount).
		Int("enabled_clients", pStats.EnabledClientCount).
		Msg("starting SNIProxy-Gateway in STRICT whitelist mode (fail-closed)")

	if pStats.EnabledExactCount+pStats.EnabledWildcardCount == 0 {
		logger.Warn().Msg("domain whitelist is currently empty: ALL DNS and proxy requests will be DENIED (fail-closed)")
	}
	if pStats.EnabledClientCount == 0 {
		logger.Warn().Msg("client whitelist is currently empty: ALL clients will be DENIED (fail-closed)")
	}

	// 启动可选监控与 pprof 端点
	if proxyCfg.BindPrometheus != "" {
		p := prometheusmetrics.NewPrometheusProvider(metrics.DefaultRegistry, "sniproxy_gateway", proxyCfg.PublicIPv4, prometheus.DefaultRegisterer, time.Second)
		go p.UpdatePrometheusMetrics()
		go func() {
			logger.Info().Str("address", proxyCfg.BindPrometheus).Msg("starting metrics server")
			promServer := &http.Server{
				Addr:              proxyCfg.BindPrometheus,
				Handler:           promhttp.Handler(),
				ReadHeaderTimeout: 5 * time.Second,
			}
			if err := promServer.ListenAndServe(); err != nil {
				logger.Error().Err(err).Msg("metrics server stopped")
			}
		}()
	}

	if proxyCfg.BindPprof != "" {
		if !isLoopbackAddr(proxyCfg.BindPprof) {
			logger.Warn().Msgf("pprof is bound to %s, which is not loopback", proxyCfg.BindPprof)
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/debug/pprof/", nethttppprof.Index)
		mux.HandleFunc("/debug/pprof/cmdline", nethttppprof.Cmdline)
		mux.HandleFunc("/debug/pprof/profile", nethttppprof.Profile)
		mux.HandleFunc("/debug/pprof/symbol", nethttppprof.Symbol)
		mux.HandleFunc("/debug/pprof/trace", nethttppprof.Trace)
		pprofServer := &http.Server{
			Addr:              proxyCfg.BindPprof,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			if err := pprofServer.ListenAndServe(); err != nil {
				logger.Error().Err(err).Msg("pprof server stopped")
			}
		}()
	}

	if prof == "goroutineleak" && !sniproxy.GoroutineLeakProfileAvailable() {
		logger.Warn().Msg("goroutine leak profile is unavailable in this build")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 注册平台相关的热重载信号（Unix: SIGHUP）与远程黑名单订阅定时更新
	startReloadSignalWatcher(ctx, gw, logger)
	gw.StartSubscriptions(ctx)

	// 按配置启动独立端口的中文 Web 管理后台（仅受信任管理设备可访问，独立于代理客户端授权）
	if gwCfg.Management.Enabled {
		mgmtSrv, err := management.NewServer(management.Options{
			Gateway:      gw,
			AuthFile:     gwCfg.Management.AuthFile,
			InitPassword: os.Getenv("SNIPROXY_MANAGEMENT_INIT_PASSWORD"),
			BuildInfo: management.BuildInfo{
				Version: version,
				Commit:  commit,
			},
			Logger: logger,
		})
		if err != nil {
			return fmt.Errorf("failed to initialize management web server: %w", err)
		}
		go func() {
			if err := mgmtSrv.ListenAndServe(ctx, gwCfg.Management.Bind); err != nil {
				logger.Error().Err(err).Str("bind", gwCfg.Management.Bind).Msg("management web server exited with error")
			}
		}()
	}

	// 所有安全策略已同步初始化完毕，正式开启对外监听。
	for _, addr := range proxyCfg.BindHTTPListeners {
		go sniproxy.RunHTTP(proxyCfg, addr, logger)
	}
	for _, addr := range proxyCfg.BindHTTPSListeners {
		go sniproxy.RunHTTPS(proxyCfg, addr, logger)
	}
	go sniproxy.RunDNS(proxyCfg, logger)

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	sig := <-sigChan
	logger.Info().Msgf("received signal %v, shutting down strict gateway...", sig)
	cancel()
	time.Sleep(1 * time.Second)
	logger.Info().Msg("strict gateway shutdown complete")
	return nil
}
