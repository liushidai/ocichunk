package integration

import (
	"bytes"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/liushidai/ocichunk/internal/config"
	"github.com/liushidai/ocichunk/internal/proxy"
)

// 本文件覆盖普通转发的缓冲租约、超时、下载中断、分页与错误响应。

// gateUpstream 是一个「读取请求体前先阻塞」的上游：第一个请求会停在读取请求体之前，
// 便于观察代理是否仍然持有未知长度请求体的缓冲租约。
//
// mock 上游（registrytest）总是先 io.ReadAll(req.Body) 再调用 Hook，无法制造「上游迟迟
// 不消费请求体」的场景，因此这里自建一个可控上游。
type gateUpstream struct {
	server *httptest.Server
	// arrived 在第一个请求进入处理器（尚未读取请求体）时关闭。
	arrived chan struct{}
	// release 关闭后处理器才开始读取请求体。
	release chan struct{}

	requests      atomic.Int32
	concurrent    atomic.Int32
	maxConcurrent atomic.Int32

	mu     sync.Mutex
	bodies map[string][]byte
}

func newGateUpstream(t *testing.T) *gateUpstream {
	t.Helper()
	g := &gateUpstream{
		arrived: make(chan struct{}),
		release: make(chan struct{}),
		bodies:  make(map[string][]byte),
	}
	g.server = httptest.NewTLSServer(http.HandlerFunc(g.handle))
	t.Cleanup(g.server.Close)
	return g
}

func (g *gateUpstream) handle(w http.ResponseWriter, r *http.Request) {
	n := g.requests.Add(1)
	cur := g.concurrent.Add(1)
	defer g.concurrent.Add(-1)
	for {
		old := g.maxConcurrent.Load()
		if cur <= old || g.maxConcurrent.CompareAndSwap(old, cur) {
			break
		}
	}
	// 关键：在读取请求体之前阻塞，让代理侧的请求体写入无法完成。
	if n == 1 {
		close(g.arrived)
		<-g.release
	}
	body, _ := io.ReadAll(r.Body)
	g.mu.Lock()
	g.bodies[r.URL.Path] = body
	g.mu.Unlock()
	w.Header().Set("Docker-Content-Digest", "sha256:"+strings.Repeat("0", 64))
	w.WriteHeader(http.StatusCreated)
}

// newGateEnv 启动使用 gateUpstream 的代理环境。
func newGateEnv(t *testing.T, maxRequestBytes int64) (*httptest.Server, *gateUpstream) {
	t.Helper()
	up := newGateUpstream(t)
	cfg := &config.Config{
		Server: config.ServerConfig{Listen: "127.0.0.1:0"},
		Upstream: config.UpstreamConfig{
			URL:  up.server.URL,
			Auth: config.AuthConfig{Mode: config.AuthModePassthrough},
		},
		Upload: config.UploadConfig{
			ChunkBytes:         4 * KiB,
			MaxRequestBytes:    maxRequestBytes,
			MaxConcurrent:      2,
			MaxRetries:         3,
			RetryBase:          10 * time.Millisecond,
			RetryMax:           50 * time.Millisecond,
			RequestTimeout:     5 * time.Second,
			SessionIdleTimeout: time.Minute,
			MaxSessions:        16,
		},
		Log: config.LogConfig{Level: "error", Format: "text"},
	}
	pool := x509.NewCertPool()
	pool.AddCert(up.server.Certificate())
	srv, err := proxy.NewWithOptions(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), proxy.Options{UpstreamRootCAs: pool})
	if err != nil {
		t.Fatalf("创建代理失败: %v", err)
	}
	t.Cleanup(srv.Close)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, up
}

// 问题 1：TestReview2UnknownLengthBodyLeaseCoversTransport 验证未知长度请求体的缓冲租约覆盖
// 整个缓冲生命周期：上游在读取请求体前阻塞时，租约必须仍被第一个请求持有，
// 第二个并发 chunked 请求不得越过信号量到达上游。
func TestReview2UnknownLengthBodyLeaseCoversTransport(t *testing.T) {
	const maxBody = 16 * MiB
	ts, up := newGateEnv(t, maxBody)

	send := func(path string, size int) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodPut, ts.URL+path, chunkedReader{bytes.NewReader(randomBytes(t, size))})
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		return (&http.Client{Timeout: 60 * time.Second}).Do(req)
	}

	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(up.release) }) }
	t.Cleanup(release)

	type result struct {
		resp *http.Response
		err  error
	}
	results := make(chan result, 2)
	go func() {
		resp, err := send("/v2/review/manifests/lease-first", maxBody)
		results <- result{resp, err}
	}()

	select {
	case <-up.arrived:
	case <-time.After(20 * time.Second):
		t.Fatal("第一个请求未能到达上游")
	}

	go func() {
		resp, err := send("/v2/review/manifests/lease-second", MiB)
		results <- result{resp, err}
	}()

	// 第一个请求仍被上游阻塞在「读取请求体之前」；此时它必须继续持有缓冲租约，
	// 第二个请求必须仍卡在信号量上，上游只能看到 1 个请求。
	time.Sleep(500 * time.Millisecond)
	gotRequests := up.requests.Load()
	gotConcurrent := up.maxConcurrent.Load()
	release()
	if gotRequests != 1 || gotConcurrent != 1 {
		t.Fatalf("第一个请求缓冲期间：上游收到 %d 个请求、最大并发 %d（期望 1/1）",
			gotRequests, gotConcurrent)
	}

	for i := 0; i < 2; i++ {
		select {
		case r := <-results:
			if r.err != nil {
				t.Fatalf("并发 chunked 写请求失败: %v", r.err)
			}
			body := readBody(t, r.resp)
			if r.resp.StatusCode != http.StatusCreated {
				t.Fatalf("并发 chunked 写请求期望 201，实际 %d: %s", r.resp.StatusCode, body)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("并发 chunked 写请求超时未返回")
		}
	}

	// 放开后两个请求都必须成功且内容完整（租约释放后可继续串行转发）。
	if got := up.requests.Load(); got != 2 {
		t.Fatalf("上游应收到 2 个请求，实际 %d", got)
	}
	up.mu.Lock()
	defer up.mu.Unlock()
	if got := up.bodies["/v2/review/manifests/lease-first"]; len(got) != maxBody {
		t.Fatalf("第一个请求体长度 %d，期望 %d", len(got), maxBody)
	}
	if got := up.bodies["/v2/review/manifests/lease-second"]; len(got) != MiB {
		t.Fatalf("第二个请求体长度 %d，期望 %d", len(got), MiB)
	}
}

// 问题 2：TestReview2ForwardRespectsRequestTimeout 普通转发必须受 request_timeout 约束。
func TestReview2ForwardRespectsRequestTimeout(t *testing.T) {
	opts := defaultOptions()
	opts.requestTimeout = 30 * time.Millisecond
	env := newEnv(t, opts)
	env.upstream.AddManifest("review", "slow", []byte(`{"schemaVersion":2}`), "application/vnd.oci.image.manifest.v1+json")
	env.upstream.Hook = func(w http.ResponseWriter, req *http.Request) bool {
		if req.URL.Path != "/v2/review/manifests/slow" {
			return false
		}
		time.Sleep(300 * time.Millisecond)
		return false // 交给 mock 正常处理。
	}

	resp := env.do(http.MethodGet, "/v2/review/manifests/slow", nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("上游超过 request_timeout 时应返回 504，实际 %d: %s", resp.StatusCode, body)
	}
	if !bytes.Contains(body, []byte(`"code":"TIMEOUT"`)) {
		t.Fatalf("超时响应必须是 OCI TIMEOUT 错误，实际 %s", body)
	}
}

// 问题 2（护栏）：TestReview2ForwardTimeoutDoesNotTruncateBody request_timeout 只覆盖「到响应头为止」，
// 响应体的慢速流式转发不得被超时截断。本用例是防回归护栏（修复前后都必须通过）。
func TestReview2ForwardTimeoutDoesNotTruncateBody(t *testing.T) {
	opts := defaultOptions()
	opts.requestTimeout = 100 * time.Millisecond
	env := newEnv(t, opts)
	const parts, partSize = 10, 40
	env.upstream.Hook = func(w http.ResponseWriter, req *http.Request) bool {
		if req.Method != http.MethodGet || !strings.Contains(req.URL.Path, "/blobs/") {
			return false
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		fl := w.(http.Flusher)
		for i := 0; i < parts; i++ {
			_, _ = w.Write(bytes.Repeat([]byte{byte('a' + i)}, partSize))
			fl.Flush()
			time.Sleep(30 * time.Millisecond) // 总时长约 300ms > request_timeout
		}
		return true
	}
	path := "/v2/review/blobs/" + digestOf([]byte("stream"))
	resp := env.do(http.MethodGet, path, nil, nil)
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("慢速响应体不得因 request_timeout 被截断: %v（已读 %d 字节）", err, len(data))
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("期望 200，实际 %d: %s", resp.StatusCode, data)
	}
	if len(data) != parts*partSize {
		t.Fatalf("响应体长度 %d，期望 %d", len(data), parts*partSize)
	}
}

// 问题 2（对照）：TestReview2ForwardFastUpstreamOK 上游响应快于 request_timeout 时正常返回。
func TestReview2ForwardFastUpstreamOK(t *testing.T) {
	opts := defaultOptions()
	opts.requestTimeout = 200 * time.Millisecond
	env := newEnv(t, opts)
	manifest := []byte(`{"schemaVersion":2,"slow":false}`)
	env.upstream.AddManifest("review", "fast", manifest, "application/vnd.oci.image.manifest.v1+json")
	env.upstream.Hook = func(w http.ResponseWriter, req *http.Request) bool {
		if req.URL.Path != "/v2/review/manifests/fast" {
			return false
		}
		time.Sleep(20 * time.Millisecond)
		return false
	}
	resp := env.do(http.MethodGet, "/v2/review/manifests/fast", nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("期望 200，实际 %d: %s", resp.StatusCode, body)
	}
	if !bytes.Equal(body, manifest) {
		t.Fatalf("响应体不一致: %s", body)
	}
}

// 问题 8：TestReview2AbortTruncatedUpstreamBody 上游响应体中断时，下游必须感知传输失败，
// 不能收到「正常结束的 200 + 部分内容」。
func TestReview2AbortTruncatedUpstreamBody(t *testing.T) {
	cases := []struct {
		name   string
		hook   func(digest string) func(http.ResponseWriter, *http.Request) bool
		report string
	}{
		{
			name: "chunked 响应中途断连",
			hook: func(string) func(http.ResponseWriter, *http.Request) bool {
				return func(w http.ResponseWriter, req *http.Request) bool {
					w.Header().Set("Content-Type", "application/octet-stream")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("blob-prefix"))
					w.(http.Flusher).Flush()
					conn, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						_ = conn.Close()
					}
					return true
				}
			},
		},
		{
			name: "声明 Content-Length 但提前断连",
			hook: func(string) func(http.ResponseWriter, *http.Request) bool {
				return func(w http.ResponseWriter, req *http.Request) bool {
					w.Header().Set("Content-Type", "application/octet-stream")
					w.Header().Set("Content-Length", "100")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("blob-prefix"))
					w.(http.Flusher).Flush()
					conn, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						_ = conn.Close()
					}
					return true
				}
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := newEnv(t, defaultOptions())
			env.upstream.Hook = c.hook("")
			path := "/v2/review/blobs/" + digestOf([]byte(c.name))
			req, err := http.NewRequest(http.MethodGet, env.proxy.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			// 不能用 env.do：它把 client.Do 的错误直接判为测试失败，而这里正是要断言
			// 客户端必须看到错误（Do 报错或读取响应体报错，二者皆可）。
			resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
			if err != nil {
				if isTruncationError(err.Error()) {
					return // 响应头之前连接就被中止，同样是客户端可感知的失败。
				}
				t.Fatalf("客户端错误信息应反映传输中断，实际: %v", err)
			}
			data, readErr := io.ReadAll(resp.Body)
			resp.Body.Close()
			if readErr == nil {
				t.Fatalf("上游响应中断时客户端必须读到错误，实际干净收到 %d 字节: %q", len(data), data)
			}
		})
	}
}

// isTruncationError 判断客户端错误是否由连接被中止引起（而非其它协议错误）。
func isTruncationError(msg string) bool {
	for _, s := range []string{"EOF", "connection reset", "broken pipe", "unexpected EOF"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// 问题 8（对照）：TestReview2AbortTruncatedUpstreamBodyControl 上游正常完整响应时客户端不得出现错误。
func TestReview2AbortTruncatedUpstreamBodyControl(t *testing.T) {
	env := newEnv(t, defaultOptions())
	want := randomBytes(t, 8*KiB)
	env.upstream.Hook = func(w http.ResponseWriter, req *http.Request) bool {
		if req.Method != http.MethodGet || !strings.Contains(req.URL.Path, "/blobs/") {
			return false
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(want)
		return true
	}
	path := "/v2/review/blobs/" + digestOf([]byte("complete"))
	resp := env.do(http.MethodGet, path, nil, nil)
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("完整响应不得报错: %v", err)
	}
	if !bytes.Equal(data, want) {
		t.Fatalf("响应体不一致：长度 %d vs %d", len(data), len(want))
	}
}

// 问题 13：TestReview2LinkHeaderLocalized Link 分页头里的上游绝对 URL 必须改写为代理本地地址。
func TestReview2LinkHeaderLocalized(t *testing.T) {
	cases := []struct {
		name      string
		link      string
		wantLink  string
		status    int
		forbidden []string
		errorCode string
	}{
		{
			name:     "绝对同源 URL",
			link:     `<{base}/v2/a/tags/list?n=1&last=a>; rel="next"`,
			wantLink: `</v2/a/tags/list?n=1&last=a>; rel="next"`,
			status:   http.StatusOK,
		},
		{
			name:     "相对 URL",
			link:     `</v2/a/tags/list?n=2>; rel="next"`,
			wantLink: `</v2/a/tags/list?n=2>; rel="next"`,
			status:   http.StatusOK,
		},
		{
			name:     "多项 next 与 prev",
			link:     `<{base}/v2/a/tags/list?n=1&last=a>; rel="next", <{base}/v2/a/tags/list?n=2&last=b>; rel="prev"`,
			wantLink: `</v2/a/tags/list?n=1&last=a>; rel="next", </v2/a/tags/list?n=2&last=b>; rel="prev"`,
			status:   http.StatusOK,
		},
		{
			name:      "外域 URL 整份拒绝",
			link:      `<https://evil.example.com/v2/a/tags/list?n=1>; rel="next"`,
			status:    http.StatusBadGateway,
			errorCode: `"code":"FOREIGN_LOCATION"`,
			forbidden: []string{"evil.example.com"},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := newEnv(t, defaultOptions())
			base := env.upstream.URL()
			link := strings.ReplaceAll(c.link, "{base}", base)
			env.upstream.Hook = func(w http.ResponseWriter, req *http.Request) bool {
				if req.URL.Path != "/v2/a/tags/list" {
					return false
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Link", link)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"name":"a","tags":["a"]}`))
				return true
			}

			resp := env.do(http.MethodGet, "/v2/a/tags/list", nil, nil)
			body := readBody(t, resp)
			if resp.StatusCode != c.status {
				t.Fatalf("期望 %d，实际 %d: %s", c.status, resp.StatusCode, body)
			}
			if c.errorCode != "" {
				if !bytes.Contains(body, []byte(c.errorCode)) {
					t.Fatalf("错误响应应含 %s，实际 %s", c.errorCode, body)
				}
				for _, f := range c.forbidden {
					if bytes.Contains(body, []byte(f)) {
						t.Fatalf("错误响应不得泄漏外域地址 %q: %s", f, body)
					}
				}
				for _, v := range resp.Header.Values("Link") {
					for _, f := range c.forbidden {
						if strings.Contains(v, f) {
							t.Fatalf("响应头不得泄漏外域地址 %q: %s", f, v)
						}
					}
				}
				if len(resp.Header.Values("Link")) != 0 {
					t.Fatalf("拒绝响应不得带 Link 头: %v", resp.Header.Values("Link"))
				}
				return
			}
			got := resp.Header.Values("Link")
			if len(got) != 1 || got[0] != c.wantLink {
				t.Fatalf("Link 头应为 %q，实际 %v", c.wantLink, got)
			}
			if strings.Contains(got[0], strings.TrimPrefix(base, "https://")) {
				t.Fatalf("Link 头不得包含上游 host: %s", got[0])
			}
		})
	}
}

// 问题 2：TestReview2BaseEndpointRespectsRequestTimeout /v2/ 也必须受 request_timeout 约束。
func TestReview2BaseEndpointRespectsRequestTimeout(t *testing.T) {
	opts := defaultOptions()
	opts.requestTimeout = 30 * time.Millisecond
	env := newEnv(t, opts)
	env.upstream.Hook = func(w http.ResponseWriter, req *http.Request) bool {
		if req.URL.Path != "/v2/" {
			return false
		}
		time.Sleep(300 * time.Millisecond)
		return false
	}
	resp := env.do(http.MethodGet, "/v2/", nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("慢 /v2/ 期望 504，实际 %d: %s", resp.StatusCode, body)
	}
	if !bytes.Contains(body, []byte(`"code":"TIMEOUT"`)) {
		t.Fatalf("超时响应必须是 OCI TIMEOUT 错误，实际 %s", body)
	}
}

// 问题 14：TestReview2TruncatedErrorBodyCorrectLength 截短上游错误体后必须给出正确的 Content-Length。
func TestReview2TruncatedErrorBodyCorrectLength(t *testing.T) {
	cases := []struct {
		name   string
		size   int
		expect int
	}{
		{"超过上限被截短", 40 * KiB, 32 * KiB},
		{"小错误体原样转发", 1000, 1000},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := newEnv(t, defaultOptions())
			errBody := bytes.Repeat([]byte("E"), c.size)
			env.upstream.Hook = func(w http.ResponseWriter, req *http.Request) bool {
				if req.Method != http.MethodPost || !strings.Contains(req.URL.Path, "/blobs/uploads/") {
					return false
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", strconv.Itoa(len(errBody)))
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write(errBody)
				return true
			}

			resp := env.do(http.MethodPost, "/v2/review/blobs/uploads/", nil, nil)
			data, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatalf("读取错误响应体失败（Content-Length 与实际不符）: %v（已读 %d 字节）", err, len(data))
			}
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("期望 503，实际 %d: %s", resp.StatusCode, data)
			}
			if len(data) != c.expect {
				t.Fatalf("错误体长度 %d，期望 %d", len(data), c.expect)
			}
			if got := resp.Header.Get("Content-Length"); got != strconv.Itoa(c.expect) {
				t.Fatalf("Content-Length 应为 %d，实际 %q", c.expect, got)
			}
		})
	}
}
