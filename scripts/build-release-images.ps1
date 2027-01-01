# SNIProxy-Gateway 本地多架构 Docker 镜像 tar 构建脚本（无需本机安装 Docker Daemon）
# 产物输出至 ./dist/ 目录：
#   - sniproxy-gateway-<version>-linux-amd64.tar
#   - sniproxy-gateway-<version>-linux-arm64.tar
#   - SHA256SUMS.txt

param(
    [string]$Version = "v0.1.0-beta.1",
    [string]$OutDir = "dist"
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $repoRoot

$commit = (git rev-parse --short HEAD).Trim()
if (-not $commit) { $commit = "unknown" }

# 查找本机标准 Mozilla PEM 根证书包（用于容器内 DoH/DoT 上游 TLS 校验）
$caCandidates = @(
    "$env:LOCALAPPDATA\Programs\Python\Python311\Lib\site-packages\certifi\cacert.pem",
    "$env:LOCALAPPDATA\Programs\Git\ucrt64\etc\ssl\certs\ca-bundle.crt",
    "C:\Program Files\Git\ucrt64\etc\ssl\certs\ca-bundle.crt",
    "C:\Program Files\Git\usr\ssl\certs\ca-bundle.crt"
)
$caBundle = $caCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $caBundle) {
    throw "未找到本机 PEM CA 证书包，无法打包内置根证书。"
}
Write-Host "Using CA bundle: $caBundle"

$goroot = (go env GOROOT).Trim()
$zoneinfoZip = Join-Path $goroot "lib\time\zoneinfo.zip"
if (-not (Test-Path $zoneinfoZip)) {
    throw "未找到 Go 标准时区库: $zoneinfoZip"
}
Write-Host "Using zoneinfo zip: $zoneinfoZip"

$fullOutDir = Join-Path $repoRoot $OutDir
New-Item -ItemType Directory -Force -Path $fullOutDir | Out-Null

$shaLines = @()
foreach ($arch in @("amd64", "arm64")) {
    $binPath = Join-Path $fullOutDir "sniproxy-linux-$arch"
    $tarName = "sniproxy-gateway-$Version-linux-$arch.tar"
    $tarPath = Join-Path $fullOutDir $tarName

    Write-Host "=== Building static binary: linux/$arch ($Version, $commit) ==="
    $env:CGO_ENABLED = "0"
    $env:GOOS = "linux"
    $env:GOARCH = $arch
    go build -trimpath -ldflags "-s -w -X main.version=$Version -X main.commit=$commit" -o $binPath ./cmd/sniproxy
    if ($LASTEXITCODE -ne 0) { throw "go build failed for linux/$arch" }

    Remove-Item Env:\GOOS, Env:\GOARCH, Env:\CGO_ENABLED -ErrorAction SilentlyContinue

    Write-Host "=== Packaging & verifying Docker image tar: $tarName ==="
    go run ./scripts/build-docker-tar.go `
        -arch $arch `
        -binary $binPath `
        -ca-bundle $caBundle `
        -zoneinfo-zip $zoneinfoZip `
        -repo "sniproxy-gateway" `
        -version $Version `
        -commit $commit `
        -output $tarPath
    if ($LASTEXITCODE -ne 0) { throw "build-docker-tar failed for linux/$arch" }

    # 清理中间裸二进制，仅保留最终镜像 tar 产物
    Remove-Item $binPath -Force -ErrorAction SilentlyContinue

    $hash = (Get-FileHash $tarPath -Algorithm SHA256).Hash.ToLower()
    $shaLines += "$hash  $tarName"
}

$shaFile = Join-Path $fullOutDir "SHA256SUMS.txt"
Set-Content -Path $shaFile -Value ($shaLines -join "`n") -Encoding Ascii -NoNewline
Write-Host "`n=== Build complete ==="
Get-Content $shaFile
