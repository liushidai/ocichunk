package config

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func baseYAML() string {
	return `
server:
  listen: ':8080'
  auth:
    mode: none
upstream:
  url: https://registry.example.com
  auth:
    mode: passthrough
upload:
  chunk_bytes: 16777216
  max_request_bytes: 67108864
  max_concurrent: 2
  max_retries: 5
  retry_base: 1s
  retry_max: 15s
  request_timeout: 120s
  session_idle_timeout: 30m
  max_sessions: 128
log:
  level: info
  format: json
`
}

func TestParseDefaults(t *testing.T) {
	cfg, err := Parse([]byte(`
upstream:
  url: https://registry.example.com
`))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if cfg.Upload.ChunkBytes != DefaultChunkBytes {
		t.Fatalf("默认 chunk_bytes 错误: %d", cfg.Upload.ChunkBytes)
	}
	if cfg.Server.Listen != DefaultListen {
		t.Fatalf("默认 listen 错误: %s", cfg.Server.Listen)
	}
	if cfg.Upload.SessionIdleTimeout != 30*60*1e9 {
		t.Fatalf("默认 session_idle_timeout 错误: %v", cfg.Upload.SessionIdleTimeout)
	}
	if cfg.Upload.RequestTimeout.Seconds() != 120 {
		t.Fatalf("默认 request_timeout 错误: %v", cfg.Upload.RequestTimeout)
	}
}

func TestParseSpecExample(t *testing.T) {
	cfg, err := Parse([]byte(baseYAML()))
	if err != nil {
		t.Fatalf("规格示例配置应可解析: %v", err)
	}
	if cfg.Upload.ChunkBytes != 16777216 || cfg.Upload.MaxRequestBytes != 67108864 {
		t.Fatalf("数值字段解析错误: %+v", cfg.Upload)
	}
	if cfg.Upstream.URL != "https://registry.example.com" {
		t.Fatalf("upstream.url 错误: %s", cfg.Upstream.URL)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	_, err := Parse([]byte(baseYAML() + "\nunexpected: true\n"))
	if err == nil {
		t.Fatal("未知字段应被拒绝")
	}
	_, err = Parse([]byte(strings.Replace(baseYAML(), "max_retries: 5", "max_retries: 5\n  mystery: 1", 1)))
	if err == nil {
		t.Fatal("upload 下的未知字段应被拒绝")
	}
}

func TestValidationRequiresHTTPSSingleOrigin(t *testing.T) {
	cases := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{"https", "https://registry.example.com", false},
		{"https with port", "https://registry.example.com:5000", false},
		{"http", "http://registry.example.com", true},
		{"with userinfo", "https://user:pass@registry.example.com", true},
		{"with query", "https://registry.example.com?x=1", true},
		{"with fragment", "https://registry.example.com#frag", true},
		{"with path", "https://registry.example.com/base", true},
		{"empty", "", true},
		{"no scheme", "registry.example.com", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			yaml := strings.Replace(baseYAML(), "https://registry.example.com", c.url, 1)
			_, err := Parse([]byte(yaml))
			if (err != nil) != c.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, c.wantErr)
			}
		})
	}
}

func TestValidationRejectsChunkOverMaxRequest(t *testing.T) {
	yaml := strings.Replace(baseYAML(), "chunk_bytes: 16777216", "chunk_bytes: 8388608", 1)
	yaml = strings.Replace(yaml, "max_request_bytes: 67108864", "max_request_bytes: 4194304", 1)
	if _, err := Parse([]byte(yaml)); err == nil {
		t.Fatal("chunk > max_request 必须拒绝")
	}
}

func TestValidationRejectsBadAuthCombinations(t *testing.T) {
	// 托管上游凭证必须配合本地认证。
	dir := t.TempDir()
	user := writeFile(t, dir, "u", "u\n", 0o600)
	pass := writeFile(t, dir, "p", "p\n", 0o600)
	yaml := strings.Replace(baseYAML(), "mode: passthrough", "mode: basic", 1)
	yaml = strings.Replace(yaml, "  auth:\n    mode: basic", "  auth:\n    mode: basic\n    username_file: "+user+"\n    password_file: "+pass, 1)
	if _, err := Parse([]byte(yaml)); err == nil {
		t.Fatal("托管上游凭证 + 无本地认证必须拒绝")
	}

	// server.auth 不允许 passthrough。
	yaml = strings.Replace(baseYAML(), "    mode: none", "    mode: passthrough", 1)
	if _, err := Parse([]byte(yaml)); err == nil {
		t.Fatal("server.auth.mode=passthrough 必须拒绝")
	}
}

// TestValidationRejectsLocalBasicWithPassthrough（审查 8）：代理自身 Basic 认证不能与
// 上游透传同时启用，否则客户端发给代理的本地凭证会被原样转发给上游。
// 上游模式省略（默认透传）同样必须拒绝；两种受支持的组合仍可正常加载。
func TestValidationRejectsLocalBasicWithPassthrough(t *testing.T) {
	dir := t.TempDir()
	user := writeFile(t, dir, "u", "proxy\n", 0o600)
	pass := writeFile(t, dir, "p", "secret\n", 0o600)

	localBasic := strings.Replace(baseYAML(), "    mode: none",
		"    mode: basic\n    username_file: "+user+"\n    password_file: "+pass, 1)

	// 显式 passthrough：拒绝。
	if _, err := Parse([]byte(localBasic)); err == nil {
		t.Fatal("server.auth.mode=basic + upstream.auth.mode=passthrough 必须拒绝")
	}
	// 上游模式省略（默认透传）：同样拒绝，不能靠默认值绕过认证边界。
	omitted := strings.Replace(localBasic, "  auth:\n    mode: passthrough\n", "", 1)
	if strings.Contains(omitted, "passthrough") {
		t.Fatal("测试构造错误：上游透传未被移除")
	}
	if _, err := Parse([]byte(omitted)); err == nil {
		t.Fatal("server.auth.mode=basic + 上游模式省略（默认透传）必须拒绝")
	}

	// 受支持的组合一：none + passthrough（基础配置）。
	if _, err := Parse([]byte(baseYAML())); err != nil {
		t.Fatalf("none + passthrough 应可加载: %v", err)
	}
	// 受支持的组合二：basic + basic（本地认证 + 托管上游凭证）。
	upstreamBasic := strings.Replace(localBasic, "    mode: passthrough",
		"    mode: basic\n    username_file: "+user+"\n    password_file: "+pass, 1)
	cfg, err := Parse([]byte(upstreamBasic))
	if err != nil {
		t.Fatalf("basic + basic 应可加载: %v", err)
	}
	if err := cfg.AuthBoundaryError(); err != nil {
		t.Fatalf("basic + basic 应满足认证边界: %v", err)
	}
}

// TestProbeTarget（审查 9）：健康检查的 scheme 必须与监听协议一致。
func TestProbeTarget(t *testing.T) {
	scheme, addr := ProbeTarget(":8080", false)
	if scheme != "http" || addr != "127.0.0.1:8080" {
		t.Fatalf("明文监听应为 http://127.0.0.1:8080，实际 %s://%s", scheme, addr)
	}
	scheme, addr = ProbeTarget("0.0.0.0:8443", true)
	if scheme != "https" || addr != "127.0.0.1:8443" {
		t.Fatalf("TLS 监听应为 https://127.0.0.1:8443，实际 %s://%s", scheme, addr)
	}
}

// TestProbeServerName（审查 9）：TLS 探针直连回环地址，必须改用证书自身的 SAN 校验。
func TestProbeServerName(t *testing.T) {
	if _, err := ProbeServerName(nil); err == nil {
		t.Fatal("空证书应报错")
	}
	if _, err := ProbeServerName(&x509.Certificate{Subject: pkix.Name{CommonName: "legacy"}}); err == nil {
		t.Fatal("只有 CN、没有 SAN 的证书应明确报错，而不是静默关闭校验")
	}
	dns := &x509.Certificate{DNSNames: []string{"ocichunk.internal", "alt.internal"}}
	if got, err := ProbeServerName(dns); err != nil || got != "ocichunk.internal" {
		t.Fatalf("应优先使用首个 DNS SAN，实际 %q err=%v", got, err)
	}
	ip := &x509.Certificate{IPAddresses: []net.IP{net.ParseIP("10.0.0.5")}}
	if got, err := ProbeServerName(ip); err != nil || got != "10.0.0.5" {
		t.Fatalf("没有 DNS SAN 时应使用 IP SAN，实际 %q err=%v", got, err)
	}
}

func TestSecretFilePermissions(t *testing.T) {
	dir := t.TempDir()
	loose := writeFile(t, dir, "loose", "secret\n", 0o644)
	strict := writeFile(t, dir, "strict", "secret\n", 0o600)
	yaml := strings.Replace(baseYAML(), "    mode: none", "    mode: basic\n    username_file: "+loose+"\n    password_file: "+strict, 1)
	if _, err := Parse([]byte(yaml)); err == nil {
		t.Fatal("权限过宽的 secret 文件必须拒绝")
	}
	yaml = strings.Replace(baseYAML(), "    mode: none", "    mode: basic\n    username_file: "+strict+"\n    password_file: "+strict, 1)
	if _, err := Parse([]byte(yaml)); err == nil {
		t.Fatal("username_file 与 password_file 相同必须拒绝")
	}
}

func TestSummaryHasNoSecrets(t *testing.T) {
	cfg, err := Parse([]byte(baseYAML()))
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Summary()
	if strings.Contains(s, "password") || strings.Contains(s, "secret") {
		t.Fatalf("摘要不应含敏感信息: %s", s)
	}
	if !strings.Contains(s, "chunk_bytes=16777216") {
		t.Fatalf("摘要缺少配置项: %s", s)
	}
}

func TestLocalAddr(t *testing.T) {
	cases := map[string]string{
		":8080":          "127.0.0.1:8080",
		"0.0.0.0:8080":   "127.0.0.1:8080",
		"[::]:8080":      "127.0.0.1:8080",
		"127.0.0.1:9000": "127.0.0.1:9000",
	}
	for in, want := range cases {
		if got := LocalAddr(in); got != want {
			t.Fatalf("LocalAddr(%q)=%q want %q", in, got, want)
		}
	}
}

func TestParseRejectsBadDurations(t *testing.T) {
	yaml := strings.Replace(baseYAML(), "retry_base: 1s", "retry_base: 1", 1)
	if _, err := Parse([]byte(yaml)); err == nil {
		t.Fatal("非 duration 字符串必须拒绝")
	}
}

func TestTwoUpstreamsSwitchable(t *testing.T) {
	// 同一镜像通过配置切换上游，无需改代码。
	a := strings.Replace(baseYAML(), "https://registry.example.com", "https://zot-a.example.com", 1)
	b := strings.Replace(baseYAML(), "https://registry.example.com", "https://zot-b.example.com:5000", 1)
	ca, err := Parse([]byte(a))
	if err != nil {
		t.Fatal(err)
	}
	cb, err := Parse([]byte(b))
	if err != nil {
		t.Fatal(err)
	}
	if ca.UpstreamURL().Host == cb.UpstreamURL().Host {
		t.Fatal("不同配置应产生不同上游")
	}
	if ca.UpstreamURL().Host != "zot-a.example.com" || cb.UpstreamURL().Host != "zot-b.example.com:5000" {
		t.Fatalf("上游 host 解析错误: %s / %s", ca.UpstreamURL().Host, cb.UpstreamURL().Host)
	}
}

// TestParseExplicitZeroRetriesIsKept（复审二 问题 15）：max_retries 允许取 0（不重试），
// 显式的 0 不能被默认值覆盖；省略时才使用默认值。
func TestParseExplicitZeroRetriesIsKept(t *testing.T) {
	cfg, err := Parse([]byte(`
upstream:
  url: https://registry.example.com
upload:
  max_retries: 0
`))
	if err != nil {
		t.Fatalf("显式 max_retries: 0 是合法配置，解析失败: %v", err)
	}
	if cfg.Upload.MaxRetries != 0 {
		t.Fatalf("显式配置 0，实际最大重试次数=%d", cfg.Upload.MaxRetries)
	}
	// 其余字段仍套用默认值。
	if cfg.Upload.ChunkBytes != DefaultChunkBytes || cfg.Upload.RetryBase != DefaultRetryBase {
		t.Fatalf("省略的字段应使用默认值: chunk_bytes=%d retry_base=%s", cfg.Upload.ChunkBytes, cfg.Upload.RetryBase)
	}
	// 其他可取 0 以外的取值仍按原样保留。
	cfg, err = Parse([]byte("upstream:\n  url: https://registry.example.com\nupload:\n  max_retries: 2\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Upload.MaxRetries != 2 {
		t.Fatalf("显式配置 2，实际 %d", cfg.Upload.MaxRetries)
	}
	// 负数仍然由校验拒绝。
	if _, err := Parse([]byte("upstream:\n  url: https://registry.example.com\nupload:\n  max_retries: -1\n")); err == nil {
		t.Fatal("max_retries: -1 应被拒绝")
	}
}
