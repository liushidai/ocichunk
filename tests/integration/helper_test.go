package integration

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/liushidai/ocichunk/internal/config"
	"github.com/liushidai/ocichunk/internal/proxy"
	"github.com/liushidai/ocichunk/internal/registrytest"
)

// testEnv 是代理 + mock 上游的测试环境。
type testEnv struct {
	t        *testing.T
	upstream *registrytest.Registry
	proxy    *httptest.Server
	server   *proxy.Server
	cfg      *config.Config
}

type envOptions struct {
	chunkBytes      int64
	maxRequestBytes int64
	maxRetries      int
	retryBase       time.Duration
	retryMax        time.Duration
	maxConcurrent   int
	maxSessions     int
	// requestTimeout 是单个上游请求超时；为 0 时使用 5s。
	requestTimeout time.Duration
	serverAuth     bool
	upstreamAuth   string // "passthrough" | "basic"
	username       string
	password       string
	// upstreamUsername / upstreamPassword 是托管模式注入的上游凭证；
	// 留空时沿用 username / password。与本地账号分开，便于验证本地凭证不会被转发。
	upstreamUsername string
	upstreamPassword string
}

func defaultOptions() envOptions {
	return envOptions{
		chunkBytes:      1 << 20,
		maxRequestBytes: 2 << 20,
		maxRetries:      3,
		retryBase:       10 * time.Millisecond,
		retryMax:        50 * time.Millisecond,
		maxConcurrent:   2,
		maxSessions:     16,
		upstreamAuth:    "passthrough",
	}
}

// newEnv 启动测试环境。
func newEnv(t *testing.T, opts envOptions) *testEnv {
	t.Helper()
	up := registrytest.New()
	t.Cleanup(up.Close)

	tmp := t.TempDir()
	secretDir := filepath.Join(tmp, "secrets")
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}

	yaml := fmt.Sprintf(`
server:
  listen: '127.0.0.1:0'
  auth:
    mode: %s
upstream:
  url: %s
  auth:
    mode: %s
upload:
  chunk_bytes: %d
  max_request_bytes: %d
  max_concurrent: %d
  max_retries: %d
  retry_base: %s
  retry_max: %s
  request_timeout: 5s
  session_idle_timeout: 1m
  max_sessions: %d
log:
  level: error
  format: text
`, serverAuthMode(opts), up.URL(), opts.upstreamAuth, opts.chunkBytes, opts.maxRequestBytes,
		opts.maxConcurrent, opts.maxRetries, opts.retryBase, opts.retryMax, opts.maxSessions)

	if opts.username != "" {
		writeSecret(t, filepath.Join(secretDir, "user"), opts.username)
		writeSecret(t, filepath.Join(secretDir, "pass"), opts.password)
		if opts.serverAuth {
			yaml = replaceAuthBlock(yaml, "server", filepath.Join(secretDir, "user"), filepath.Join(secretDir, "pass"))
		}
		if opts.upstreamAuth == "basic" {
			if opts.upstreamUsername != "" {
				writeSecret(t, filepath.Join(secretDir, "upstream_user"), opts.upstreamUsername)
				writeSecret(t, filepath.Join(secretDir, "upstream_pass"), opts.upstreamPassword)
				yaml = replaceAuthBlock(yaml, "upstream",
					filepath.Join(secretDir, "upstream_user"), filepath.Join(secretDir, "upstream_pass"))
			} else {
				yaml = replaceAuthBlock(yaml, "upstream", filepath.Join(secretDir, "user"), filepath.Join(secretDir, "pass"))
			}
		}
	}
	if opts.requestTimeout > 0 {
		yaml = replace(yaml, "request_timeout: 5s", "request_timeout: "+opts.requestTimeout.String())
	}

	cfgPath := filepath.Join(tmp, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("配置加载失败: %v\n%s", err, yaml)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	pool := x509.NewCertPool()
	pool.AddCert(up.Server.Certificate())
	srv, err := proxy.NewWithOptions(cfg, logger, proxy.Options{UpstreamRootCAs: pool})
	if err != nil {
		t.Fatalf("创建代理失败: %v", err)
	}
	t.Cleanup(srv.Close)

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return &testEnv{t: t, upstream: up, proxy: ts, server: srv, cfg: cfg}
}

func serverAuthMode(o envOptions) string {
	if o.serverAuth {
		return "basic"
	}
	return "none"
}

func replaceAuthBlock(yaml, section, userFile, passFile string) string {
	old := ""
	switch section {
	case "server":
		old = "server:\n  listen: '127.0.0.1:0'\n  auth:\n    mode: basic\n"
		return replace(yaml, old, old+"    username_file: "+userFile+"\n    password_file: "+passFile+"\n")
	case "upstream":
		old = "upstream:\n  url: "
		lines := splitLines(yaml)
		for i, l := range lines {
			if l == "upstream:" {
				// 在其 auth.mode 行后插入
				for j := i; j < len(lines); j++ {
					if lines[j] == "    mode: basic" {
						lines[j] = lines[j] + "\n    username_file: " + userFile + "\n    password_file: " + passFile
						return joinLines(lines)
					}
				}
			}
		}
	}
	return yaml
}

func splitLines(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == '\n' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func joinLines(lines []string) string {
	out := ""
	for _, l := range lines {
		out += l + "\n"
	}
	return out
}

func replace(s, old, new string) string {
	if len(old) == 0 {
		return s
	}
	for i := 0; i+len(old) <= len(s); i++ {
		if s[i:i+len(old)] == old {
			return s[:i] + new + s[i+len(old):]
		}
	}
	return s
}

func writeSecret(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// digestOf 计算 sha256 digest。
func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// client 返回默认 HTTP 客户端。
func (e *testEnv) client() *http.Client {
	return &http.Client{Timeout: 30 * time.Second}
}

// do 发送请求，body 可为 nil。
func (e *testEnv) do(method, path string, body []byte, headers map[string]string) *http.Response {
	e.t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, e.proxy.URL+path, r)
	if err != nil {
		e.t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if body != nil {
		req.ContentLength = int64(len(body))
	}
	resp, err := e.client().Do(req)
	if err != nil {
		e.t.Fatalf("%s %s 失败: %v", method, path, err)
	}
	return resp
}

// readBody 读取并关闭响应体。
func readBody(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("读取响应体失败: %v", err)
	}
	return b
}
