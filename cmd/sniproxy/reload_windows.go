//go:build windows

package main

import (
	"context"

	"github.com/mosajjal/sniproxy/v2/internal/gateway"
	"github.com/rs/zerolog"
)

func startReloadSignalWatcher(_ context.Context, _ *gateway.Gateway, _ zerolog.Logger) {
	// Windows 不支持 SIGHUP，热重载通过管理接口或程序调用 gw.ReloadFromFile() 触发。
}
