package web

import "embed"

// Assets 内嵌全部中文 Apple 风格 Web 管理后台静态资源，实现单二进制零外部依赖交付。
//
//go:embed index.html assets/*
var Assets embed.FS
