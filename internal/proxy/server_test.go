package proxy

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liushidai/ocichunk/internal/config"
)

// testLogger 返回不输出任何内容的日志器。
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// baseServerConfig 返回可被 New 接受的最小配置；认证部分由各用例覆盖。
func baseServerConfig(serverMode, upstreamMode config.AuthMode) *config.Config {
	return &config.Config{
		Server: config.ServerConfig{
			Listen: "127.0.0.1:0",
			Auth:   config.AuthConfig{Mode: serverMode},
		},
		Upstream: config.UpstreamConfig{
			URL:  "https://registry.example.com",
			Auth: config.AuthConfig{Mode: upstreamMode},
		},
		Upload: config.UploadConfig{
			ChunkBytes:      1024,
			MaxRequestBytes: 2048,
			MaxConcurrent:   1,
			MaxSessions:     2,
		},
	}
}

// TestNewRejectsLocalBasicWithPassthrough（审查 8）：即使绕过配置加载直接构造 Config，
// 代理也拒绝在「本地 Basic + 上游透传」下启动，避免把本地凭证透传给上游。
func TestNewRejectsLocalBasicWithPassthrough(t *testing.T) {
	if _, err := New(baseServerConfig(config.AuthModeBasic, config.AuthModePassthrough), testLogger()); err == nil {
		t.Fatal("本地 Basic + 上游透传必须拒绝启动")
	}
	// 上游模式为零值（尚未套用默认值）时等价于默认透传，同样拒绝。
	if _, err := New(baseServerConfig(config.AuthModeBasic, ""), testLogger()); err == nil {
		t.Fatal("本地 Basic + 上游模式缺省（默认透传）必须拒绝启动")
	}
	// 托管凭证必须配合本地认证。
	if _, err := New(baseServerConfig(config.AuthModeNone, config.AuthModeBasic), testLogger()); err == nil {
		t.Fatal("托管上游凭证 + 无本地认证必须拒绝启动")
	}
}

// TestNewAcceptsSupportedAuthCombinations：两种受支持的认证组合都能正常启动。
func TestNewAcceptsSupportedAuthCombinations(t *testing.T) {
	srv, err := New(baseServerConfig(config.AuthModeNone, config.AuthModePassthrough), testLogger())
	if err != nil {
		t.Fatalf("none + passthrough 应可启动: %v", err)
	}
	srv.Close()

	dir := t.TempDir()
	cfg := baseServerConfig(config.AuthModeBasic, config.AuthModeBasic)
	cfg.Server.Auth.UsernameFile = filepath.Join(dir, "proxy_user")
	cfg.Server.Auth.PasswordFile = filepath.Join(dir, "proxy_pass")
	cfg.Upstream.Auth.UsernameFile = filepath.Join(dir, "upstream_user")
	cfg.Upstream.Auth.PasswordFile = filepath.Join(dir, "upstream_pass")
	for _, f := range []struct{ path, content string }{
		{cfg.Server.Auth.UsernameFile, "proxy\n"},
		{cfg.Server.Auth.PasswordFile, "proxy-secret\n"},
		{cfg.Upstream.Auth.UsernameFile, "zot\n"},
		{cfg.Upstream.Auth.PasswordFile, "zot-secret\n"},
	} {
		if err := os.WriteFile(f.path, []byte(f.content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srv, err = New(cfg, testLogger())
	if err != nil {
		t.Fatalf("basic + basic 应可启动: %v", err)
	}
	srv.Close()
}

// TestForwardedHeadersDropAuthAndLength（审查 8 的配套断言）：转发普通请求时，
// 客户端的 Authorization 与 Content-Length 不得原样带给上游，由代理统一设置。
func TestForwardedHeadersDropAuthAndLength(t *testing.T) {
	in := map[string][]string{
		"Authorization":  {"Basic cHJveHl1c2VyOnByb3h5cGFzcw=="},
		"Host":           {"ocichunk:8080"},
		"Content-Length": {"123"},
		"Connection":     {"keep-alive"},
		"Content-Type":   {"application/vnd.oci.image.manifest.v1+json"},
	}
	out := forwardedHeaders(in)
	for _, dropped := range []string{"Authorization", "Host", "Content-Length", "Connection"} {
		if _, ok := out[dropped]; ok {
			t.Fatalf("头 %s 不得被转发", dropped)
		}
	}
	if got := out.Get("Content-Type"); !strings.HasPrefix(got, "application/vnd.oci.image.manifest") {
		t.Fatalf("Content-Type 应保留，实际 %q", got)
	}
}
