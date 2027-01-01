//go:build !windows

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/mosajjal/sniproxy/v2/internal/gateway"
	"github.com/rs/zerolog"
)

func startReloadSignalWatcher(ctx context.Context, gw *gateway.Gateway, l zerolog.Logger) {
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	go func() {
		defer signal.Stop(sighup)
		for {
			select {
			case <-ctx.Done():
				return
			case <-sighup:
				l.Info().Msg("received SIGHUP, reloading strict gateway configuration atomically...")
				if err := gw.ReloadFromFile(); err != nil {
					l.Error().Err(err).Msg("strict gateway reload failed; previous active policy preserved")
				} else {
					st := gw.StatsSnapshot()
					l.Info().
						Uint64("policy_version", st.PolicyVersion).
						Int("enabled_domains", st.EnabledDomains).
						Int("enabled_clients", st.EnabledClients).
						Msg("strict gateway configuration reloaded successfully")
				}
			}
		}
	}()
}
