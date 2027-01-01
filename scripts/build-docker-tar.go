//go:build ignore

// build-docker-tar.go 构建可直接通过 `docker load -i <file>.tar` 导入的标准 Docker Image Save v1.2 镜像包，
// 无需本地运行 Docker Daemon，支持 linux/amd64 与 linux/arm64，并内置完整的镜像结构与 ELF 静态链接校验。
//
// 用法示例：
//   go run ./scripts/build-docker-tar.go \
//     -arch amd64 \
//     -binary ./dist/sniproxy-linux-amd64 \
//     -ca-bundle "C:/.../cacert.pem" \
//     -version v0.1.0-test \
//     -commit 1babf68 \
//     -output ./dist/sniproxy-gateway-v0.1.0-test-linux-amd64.tar
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type dockerManifestEntry struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

type dockerImageConfig struct {
	Architecture string            `json:"architecture"`
	OS           string            `json:"os"`
	Created      string            `json:"created"`
	Config       dockerRunConfig   `json:"config"`
	RootFS       dockerRootFS      `json:"rootfs"`
	History      []dockerHistory   `json:"history"`
}

type dockerRunConfig struct {
	Env          []string            `json:"Env,omitempty"`
	Entrypoint   []string            `json:"Entrypoint,omitempty"`
	Cmd          []string            `json:"Cmd,omitempty"`
	ExposedPorts map[string]struct{} `json:"ExposedPorts,omitempty"`
	WorkingDir   string              `json:"WorkingDir,omitempty"`
	Labels       map[string]string   `json:"Labels,omitempty"`
}

type dockerRootFS struct {
	Type    string   `json:"type"`
	DiffIDs []string `json:"diff_ids"`
}

type dockerHistory struct {
	Created   string `json:"created"`
	CreatedBy string `json:"created_by"`
}

type legacyLayerJSON struct {
	ID           string          `json:"id"`
	Created      string          `json:"created"`
	OS           string          `json:"os"`
	Architecture string          `json:"architecture"`
	Config       dockerRunConfig `json:"config"`
}

func main() {
	arch := flag.String("arch", "amd64", "target linux architecture: amd64 or arm64")
	binaryPath := flag.String("binary", "", "path to compiled static linux ELF binary")
	caBundlePath := flag.String("ca-bundle", "", "path to Mozilla/system PEM CA bundle")
	zoneinfoZip := flag.String("zoneinfo-zip", "", "path to Go standard lib/time/zoneinfo.zip for Asia/Shanghai & UTC TZif")
	repo := flag.String("repo", "sniproxy-gateway", "docker image repository name")
	version := flag.String("version", "v0.1.0-test", "image version tag")
	commit := flag.String("commit", "unknown", "git commit SHA")
	output := flag.String("output", "", "output .tar file path")
	flag.Parse()

	if *arch != "amd64" && *arch != "arm64" {
		fatalf("unsupported -arch %q (must be amd64 or arm64)", *arch)
	}
	if *binaryPath == "" || *output == "" {
		fatalf("-binary and -output are required")
	}

	binBytes, err := os.ReadFile(*binaryPath)
	if err != nil {
		fatalf("read binary %q: %v", *binaryPath, err)
	}
	if err := verifyStaticLinuxELF(binBytes, *arch); err != nil {
		fatalf("binary ELF validation failed: %v", err)
	}

	var caBytes []byte
	if strings.TrimSpace(*caBundlePath) != "" {
		caBytes, err = os.ReadFile(*caBundlePath)
		if err != nil {
			fatalf("read ca-bundle %q: %v", *caBundlePath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBytes) {
			fatalf("ca-bundle %q contains no valid PEM certificates", *caBundlePath)
		}
	}

	var shanghaiTZ, utcTZ []byte
	if strings.TrimSpace(*zoneinfoZip) != "" {
		shanghaiTZ, err = readFileFromZip(*zoneinfoZip, "Asia/Shanghai")
		if err != nil {
			fatalf("read Asia/Shanghai from %q: %v", *zoneinfoZip, err)
		}
		utcTZ, err = readFileFromZip(*zoneinfoZip, "UTC")
		if err != nil {
			fatalf("read UTC from %q: %v", *zoneinfoZip, err)
		}
	}

	now := time.Now().UTC().Truncate(time.Second)
	created := now.Format(time.RFC3339)

	// 1. 构建未压缩 rootfs layer.tar
	layerBytes, err := buildLayerTar(binBytes, caBytes, shanghaiTZ, utcTZ, now)
	if err != nil {
		fatalf("build layer.tar: %v", err)
	}
	layerSum := sha256Hex(layerBytes)

	// 2. 构造标准 Docker Image Config JSON
	runCfg := dockerRunConfig{
		Env: []string{
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
			"TZ=Asia/Shanghai",
			"NO_COLOR=true",
		},
		Entrypoint: []string{"/sniproxy"},
		Cmd:        []string{"--strict-gateway", "--gateway-config", "/etc/sniproxy-gateway/gateway.yaml"},
		ExposedPorts: map[string]struct{}{
			"53/udp":   {},
			"53/tcp":   {},
			"80/tcp":   {},
			"443/tcp":  {},
			"8088/tcp": {},
		},
		WorkingDir: "/",
		Labels: map[string]string{
			"org.opencontainers.image.title":       "SNIProxy-Gateway",
			"org.opencontainers.image.version":     *version,
			"org.opencontainers.image.revision":    *commit,
			"org.opencontainers.image.description": "Strict fail-closed LAN whitelist DNS and SNI gateway",
		},
	}

	imgCfg := dockerImageConfig{
		Architecture: *arch,
		OS:           "linux",
		Created:      created,
		Config:       runCfg,
		RootFS: dockerRootFS{
			Type:    "layers",
			DiffIDs: []string{"sha256:" + layerSum},
		},
		History: []dockerHistory{
			{
				Created:   created,
				CreatedBy: fmt.Sprintf("SNIProxy-Gateway build-docker-tar (linux/%s %s %s)", *arch, *version, *commit),
			},
		},
	}
	cfgBytes, err := json.Marshal(imgCfg)
	if err != nil {
		fatalf("marshal config json: %v", err)
	}
	cfgSum := sha256Hex(cfgBytes)
	cfgName := cfgSum + ".json"

	// 3. 兼容 Docker v1.2 save/load 的目录结构 (<layerID>/{VERSION,json,layer.tar}) + manifest.json + repositories
	layerID := sha256Hex([]byte(layerSum + ":" + cfgSum))
	layerEntryPath := layerID + "/layer.tar"

	legacyJSONBytes, err := json.Marshal(legacyLayerJSON{
		ID:           layerID,
		Created:      created,
		OS:           "linux",
		Architecture: *arch,
		Config:       runCfg,
	})
	if err != nil {
		fatalf("marshal legacy layer json: %v", err)
	}

	archTag := fmt.Sprintf("%s-%s", *version, *arch)
	repoTags := []string{
		fmt.Sprintf("%s:%s", *repo, *version),
		fmt.Sprintf("%s:%s", *repo, archTag),
	}
	manifestBytes, err := json.Marshal([]dockerManifestEntry{
		{
			Config:   cfgName,
			RepoTags: repoTags,
			Layers:   []string{layerEntryPath},
		},
	})
	if err != nil {
		fatalf("marshal manifest.json: %v", err)
	}

	reposBytes, err := json.Marshal(map[string]map[string]string{
		*repo: {
			*version: layerID,
			archTag:  layerID,
		},
	})
	if err != nil {
		fatalf("marshal repositories: %v", err)
	}

	// 4. 写入最终 docker-save tar 文件
	if err := os.MkdirAll(filepath.Dir(*output), 0o755); err != nil {
		fatalf("mkdir output dir: %v", err)
	}
	outFile, err := os.Create(*output)
	if err != nil {
		fatalf("create output %q: %v", *output, err)
	}
	tw := tar.NewWriter(outFile)

	writeFileEntry := func(name string, mode int64, data []byte) {
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     name,
			Mode:     mode,
			Size:     int64(len(data)),
			ModTime:  now,
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			fatalf("write tar header %s: %v", name, err)
		}
		if _, err := tw.Write(data); err != nil {
			fatalf("write tar body %s: %v", name, err)
		}
	}
	writeDirEntry := func(name string, mode int64) {
		hdr := &tar.Header{
			Typeflag: tar.TypeDir,
			Name:     name,
			Mode:     mode,
			ModTime:  now,
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			fatalf("write tar dir %s: %v", name, err)
		}
	}

	writeFileEntry(cfgName, 0o644, cfgBytes)
	writeDirEntry(layerID+"/", 0o755)
	writeFileEntry(layerID+"/VERSION", 0o644, []byte("1.0"))
	writeFileEntry(layerID+"/json", 0o644, legacyJSONBytes)
	writeFileEntry(layerEntryPath, 0o644, layerBytes)
	writeFileEntry("manifest.json", 0o644, manifestBytes)
	writeFileEntry("repositories", 0o644, reposBytes)

	if err := tw.Close(); err != nil {
		_ = outFile.Close()
		fatalf("close tar writer: %v", err)
	}
	if err := outFile.Close(); err != nil {
		fatalf("close output file: %v", err)
	}

	// 5. 立即重读生成的 .tar 文件做端到端完整性自检
	if err := verifyDockerTar(*output, *arch, len(caBytes) > 0, len(shanghaiTZ) > 0); err != nil {
		fatalf("post-build verification failed for %s: %v", *output, err)
	}

	fi, _ := os.Stat(*output)
	tarBytes, _ := os.ReadFile(*output)
	fmt.Printf("[OK] Built & verified %s\n", *output)
	fmt.Printf("     Arch:       linux/%s\n", *arch)
	fmt.Printf("     RepoTags:   %s\n", strings.Join(repoTags, ", "))
	fmt.Printf("     Size:       %d bytes (%.2f MiB)\n", fi.Size(), float64(fi.Size())/(1024*1024))
	fmt.Printf("     Tar SHA256: %s\n", sha256Hex(tarBytes))
	fmt.Printf("     ConfigID:   sha256:%s\n", cfgSum)
	fmt.Printf("     LayerDiff:  sha256:%s\n", layerSum)
}

func buildLayerTar(binBytes, caBytes, shanghaiTZ, utcTZ []byte, modTime time.Time) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)

	addDir := func(name string, mode int64) error {
		return tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeDir,
			Name:     name,
			Mode:     mode,
			ModTime:  modTime,
			Uid:      0,
			Gid:      0,
			Uname:    "root",
			Gname:    "root",
			Format:   tar.FormatUSTAR,
		})
	}
	addFile := func(name string, mode int64, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     name,
			Mode:     mode,
			Size:     int64(len(data)),
			ModTime:  modTime,
			Uid:      0,
			Gid:      0,
			Uname:    "root",
			Gname:    "root",
			Format:   tar.FormatUSTAR,
		}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	dirs := []struct {
		name string
		mode int64
	}{
		{"etc/", 0o755},
		{"etc/sniproxy-gateway/", 0o755},
		{"etc/ssl/", 0o755},
		{"etc/ssl/certs/", 0o755},
		{"usr/", 0o755},
		{"usr/share/", 0o755},
		{"usr/share/zoneinfo/", 0o755},
		{"usr/share/zoneinfo/Asia/", 0o755},
		{"var/", 0o755},
		{"var/log/", 0o755},
		{"var/log/sniproxy-gateway/", 0o755},
		{"tmp/", 0o1777},
	}
	for _, d := range dirs {
		if err := addDir(d.name, d.mode); err != nil {
			return nil, err
		}
	}

	if err := addFile("sniproxy", 0o755, binBytes); err != nil {
		return nil, err
	}
	if len(caBytes) > 0 {
		if err := addFile("etc/ssl/certs/ca-certificates.crt", 0o644, caBytes); err != nil {
			return nil, err
		}
	}
	if len(shanghaiTZ) > 0 {
		if err := addFile("usr/share/zoneinfo/Asia/Shanghai", 0o644, shanghaiTZ); err != nil {
			return nil, err
		}
		if err := addFile("etc/localtime", 0o644, shanghaiTZ); err != nil {
			return nil, err
		}
	}
	if len(utcTZ) > 0 {
		if err := addFile("usr/share/zoneinfo/UTC", 0o644, utcTZ); err != nil {
			return nil, err
		}
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func readFileFromZip(zipPath, target string) ([]byte, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	for _, f := range zr.File {
		if f.Name == target {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer func() { _ = rc.Close() }()
			data, err := io.ReadAll(rc)
			if err != nil {
				return nil, err
			}
			if len(data) < 4 || string(data[:4]) != "TZif" {
				return nil, fmt.Errorf("%s is not a valid TZif file", target)
			}
			return data, nil
		}
	}
	return nil, fmt.Errorf("%s not found in %s", target, zipPath)
}

func verifyStaticLinuxELF(data []byte, arch string) error {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("not a valid ELF binary: %w", err)
	}
	defer func() { _ = f.Close() }()

	if f.Class != elf.ELFCLASS64 {
		return fmt.Errorf("expected ELF64, got %v", f.Class)
	}
	var wantMachine elf.Machine
	switch arch {
	case "amd64":
		wantMachine = elf.EM_X86_64
	case "arm64":
		wantMachine = elf.EM_AARCH64
	}
	if f.Machine != wantMachine {
		return fmt.Errorf("ELF machine mismatch: got %v, want %v", f.Machine, wantMachine)
	}
	for _, prog := range f.Progs {
		if prog.Type == elf.PT_INTERP {
			return fmt.Errorf("binary is dynamically linked (PT_INTERP present); scratch image requires CGO_ENABLED=0 static binary")
		}
	}
	return nil
}

func verifyDockerTar(tarPath, expectedArch string, expectCA bool, expectTZ bool) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	entries := make(map[string][]byte)
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("corrupt outer tar: %w", err)
		}
		if hdr.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(tr)
			if err != nil {
				return err
			}
			entries[hdr.Name] = b
		}
	}

	manifestRaw, ok := entries["manifest.json"]
	if !ok {
		return fmt.Errorf("missing manifest.json")
	}
	var manifest []dockerManifestEntry
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil || len(manifest) != 1 {
		return fmt.Errorf("invalid manifest.json: %v", err)
	}

	cfgRaw, ok := entries[manifest[0].Config]
	if !ok {
		return fmt.Errorf("missing config blob %s", manifest[0].Config)
	}
	wantCfgName := sha256Hex(cfgRaw) + ".json"
	if manifest[0].Config != wantCfgName {
		return fmt.Errorf("config filename %s does not match sha256 %s", manifest[0].Config, wantCfgName)
	}

	var imgCfg dockerImageConfig
	if err := json.Unmarshal(cfgRaw, &imgCfg); err != nil {
		return fmt.Errorf("invalid config json: %w", err)
	}
	if imgCfg.OS != "linux" || imgCfg.Architecture != expectedArch {
		return fmt.Errorf("config os/arch=%s/%s, want linux/%s", imgCfg.OS, imgCfg.Architecture, expectedArch)
	}
	if len(manifest[0].Layers) != 1 || len(imgCfg.RootFS.DiffIDs) != 1 {
		return fmt.Errorf("unexpected layer count")
	}

	layerRaw, ok := entries[manifest[0].Layers[0]]
	if !ok {
		return fmt.Errorf("missing layer blob %s", manifest[0].Layers[0])
	}
	actualDiffID := "sha256:" + sha256Hex(layerRaw)
	if actualDiffID != imgCfg.RootFS.DiffIDs[0] {
		return fmt.Errorf("layer diff_id mismatch: actual %s != config %s", actualDiffID, imgCfg.RootFS.DiffIDs[0])
	}

	// 检查 layer.tar 内部文件：/sniproxy (0755, 正确 ELF 架构)、CA 证书与 Asia/Shanghai 时区
	ltr := tar.NewReader(bytes.NewReader(layerRaw))
	var foundBin, foundCA, foundTZ bool
	for {
		hdr, err := ltr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("corrupt layer.tar: %w", err)
		}
		switch hdr.Name {
		case "sniproxy":
			if hdr.Mode&0o111 == 0 {
				return fmt.Errorf("sniproxy is not executable (mode %o)", hdr.Mode)
			}
			b, err := io.ReadAll(ltr)
			if err != nil {
				return err
			}
			if err := verifyStaticLinuxELF(b, expectedArch); err != nil {
				return err
			}
			foundBin = true
		case "etc/ssl/certs/ca-certificates.crt":
			b, err := io.ReadAll(ltr)
			if err != nil {
				return err
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(b) {
				return fmt.Errorf("embedded ca-certificates.crt is invalid")
			}
			foundCA = true
		case "usr/share/zoneinfo/Asia/Shanghai":
			b, err := io.ReadAll(ltr)
			if err != nil {
				return err
			}
			if len(b) < 4 || string(b[:4]) != "TZif" {
				return fmt.Errorf("embedded Asia/Shanghai zoneinfo is invalid")
			}
			foundTZ = true
		}
	}
	if !foundBin {
		return fmt.Errorf("layer.tar missing sniproxy binary")
	}
	if expectCA && !foundCA {
		return fmt.Errorf("layer.tar missing ca-certificates.crt")
	}
	if expectTZ && !foundTZ {
		return fmt.Errorf("layer.tar missing usr/share/zoneinfo/Asia/Shanghai")
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[ERROR] "+format+"\n", args...)
	os.Exit(1)
}
