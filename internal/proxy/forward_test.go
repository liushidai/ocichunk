package proxy

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/liushidai/ocichunk/internal/registry"
)

// TestReadBoundedBodyReleaseHoldsLease：readBoundedBody 的租约必须在显式 release 之前
// 一直被持有，而不是在读取完成后自动归还。
func TestReadBoundedBodyReleaseHoldsLease(t *testing.T) {
	s := &Server{bodySem: make(chan struct{}, 1)}
	req := httptest.NewRequest(http.MethodPut, "/v2/repo/manifests/x", bytes.NewReader([]byte("hello")))

	buf, release, err := s.readBoundedBody(req.Context(), req, 1024)
	if err != nil {
		t.Fatalf("读取请求体失败: %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("缓冲内容错误: %q", buf)
	}
	if len(s.bodySem) != 1 {
		t.Fatalf("读取完成后租约必须仍被持有，实际占用 %d", len(s.bodySem))
	}
	release()
	if len(s.bodySem) != 0 {
		t.Fatalf("release 后租约必须归还，实际占用 %d", len(s.bodySem))
	}
	// 重复 release 必须无害（Once 保护）。
	release()
	if len(s.bodySem) != 0 {
		t.Fatalf("重复 release 影响了信号量: %d", len(s.bodySem))
	}
}

// TestReadBoundedBodyTooLargeReleasesLease：超限时必须归还租约，且不返回任何字节。
func TestReadBoundedBodyTooLargeReleasesLease(t *testing.T) {
	s := &Server{bodySem: make(chan struct{}, 1)}
	req := httptest.NewRequest(http.MethodPut, "/v2/repo/manifests/x", bytes.NewReader(bytes.Repeat([]byte("x"), 100)))

	_, release, err := s.readBoundedBody(req.Context(), req, 10)
	release()
	if err == nil || !strings.Contains(err.Error(), "请求体超过配置上限") {
		t.Fatalf("超限应返回 errBodyTooLarge，实际 %v", err)
	}
	if len(s.bodySem) != 0 {
		t.Fatalf("超限后租约必须归还，实际占用 %d", len(s.bodySem))
	}
}

// TestBufferedBodyCloseReleasesLease：传给上游的请求体被关闭（传输层不再引用缓冲）时
// 才归还租约。
func TestBufferedBodyCloseReleasesLease(t *testing.T) {
	s := &Server{bodySem: make(chan struct{}, 1)}
	req := httptest.NewRequest(http.MethodPut, "/v2/repo/manifests/x", bytes.NewReader([]byte("body")))
	buf, release, err := s.readBoundedBody(req.Context(), req, 1024)
	if err != nil {
		t.Fatal(err)
	}
	body := &bufferedBody{Reader: bytes.NewReader(buf), release: release}
	if len(s.bodySem) != 1 {
		t.Fatalf("包装后租约应仍被持有，实际占用 %d", len(s.bodySem))
	}
	if err := body.Close(); err != nil {
		t.Fatalf("Close 不应报错: %v", err)
	}
	if len(s.bodySem) != 0 {
		t.Fatalf("Close 后租约必须归还，实际占用 %d", len(s.bodySem))
	}
	if err := body.Close(); err != nil {
		t.Fatalf("重复 Close 不应报错: %v", err)
	}
}

// 确保 bufferedBody 仍是 io.ReadCloser（http.NewRequest 会直接把它用作 req.Body）。
var _ io.ReadCloser = (*bufferedBody)(nil)
var _ io.Reader = (*bufferedBody)(nil)

// TestForwardUnknownLengthLeaseCoversTransport：上游迟迟不读请求体时，forward 必须继续
// 持有缓冲租约；请求完成后租约归还。
func TestForwardUnknownLengthLeaseCoversTransport(t *testing.T) {
	bodyRead := make(chan struct{})
	releaseUpstream := make(chan struct{})
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 模拟慢上游：先阻塞，再读取请求体。
		<-releaseUpstream
		_, _ = io.Copy(io.Discard, r.Body)
		close(bodyRead)
		w.WriteHeader(http.StatusCreated)
	}))
	defer upstream.Close()

	srv := newTestServerWithTLS(t, upstream)
	proxySrv := httptest.NewServer(srv.Handler())
	defer proxySrv.Close()

	var wg sync.WaitGroup
	// 先让第一个请求进入上游。
	wg.Add(1)
	go func() {
		defer wg.Done()
		sendChunked(t, proxySrv.URL+"/v2/repo/manifests/first", 8<<20)
	}()
	waitLeaseHeld(t, srv, 1)

	// 第一个请求的租约必须在整个上游调用期间保持。
	time.Sleep(100 * time.Millisecond)
	if got := len(srv.bodySem); got != 1 {
		close(releaseUpstream)
		wg.Wait()
		t.Fatalf("上游阻塞期间租约应被持有，实际占用 %d", got)
	}
	close(releaseUpstream)
	wg.Wait()
	<-bodyRead
	waitLeaseHeld(t, srv, 0)
}

// sendChunked 发送未知长度（chunked）的写请求，忽略响应内容。
func sendChunked(t *testing.T, url string, size int) {
	t.Helper()
	body := io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("x"), size)))
	req, err := http.NewRequest(http.MethodPut, url, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

// waitLeaseHeld 轮询等待 bodySem 占用数达到 want（避免依赖固定 sleep）。
func waitLeaseHeld(t *testing.T, srv *Server, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(srv.bodySem) == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("等待 bodySem 占用数达到 %d 超时，实际 %d", want, len(srv.bodySem))
}

// newTestServerWithTLS 构造信任给定 httptest TLS 上游的代理服务器。
func newTestServerWithTLS(t *testing.T, upstream *httptest.Server) *Server {
	t.Helper()
	cfg := baseServerConfig("none", "passthrough")
	cfg.Upstream.URL = upstream.URL
	cfg.Upload.MaxRequestBytes = 16 << 20
	pool := x509.NewCertPool()
	pool.AddCert(upstream.Certificate())
	srv, err := NewWithOptions(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{UpstreamRootCAs: pool})
	if err != nil {
		t.Fatalf("创建代理失败: %v", err)
	}
	t.Cleanup(srv.Close)
	return srv
}

// TestRewriteLocationHeaderLocalizes：Location 改写规则保持不变（与 Link 共用助手）。
func TestRewriteLocationHeaderLocalizes(t *testing.T) {
	base, _ := url.Parse("https://registry.example.com")
	s := newLocalizerServer(t, base)
	cases := []struct{ in, want string }{
		{"/v2/repo/blobs/uploads/up-1", "/v2/repo/blobs/uploads/up-1"},
		{"https://registry.example.com/v2/repo/blobs/sha256:abc?x=1", "/v2/repo/blobs/sha256:abc?x=1"},
		{"https://registry.example.com/v2/a/tags/list?n=1&last=a", "/v2/a/tags/list?n=1&last=a"},
	}
	for _, c := range cases {
		h := http.Header{"Location": {c.in}}
		if err := s.rewriteLocationHeader(base, h); err != nil {
			t.Fatalf("%s 改写失败: %v", c.in, err)
		}
		if got := h.Get("Location"); got != c.want {
			t.Fatalf("%s 改写为 %q，期望 %q", c.in, got, c.want)
		}
	}

	for _, bad := range []string{"https://evil.example.com/v2/x", "/other/path"} {
		h := http.Header{"Location": {bad}}
		if err := s.rewriteLocationHeader(base, h); err == nil {
			t.Fatalf("%s 应被拒绝", bad)
		}
	}
}

// TestRewriteLinkHeaderUnit：Link 拆项与改写的边界行为。
func TestRewriteLinkHeaderUnit(t *testing.T) {
	base, _ := url.Parse("https://registry.example.com")
	s := newLocalizerServer(t, base)

	t.Run("多项与参数原样保留", func(t *testing.T) {
		h := http.Header{"Link": {`<https://registry.example.com/v2/a/tags/list?n=1&last=a>; rel="next"; type="application/json", </v2/a/tags/list?n=2>; rel="prev"`}}
		if err := s.rewriteLinkHeader(base, h); err != nil {
			t.Fatal(err)
		}
		want := `</v2/a/tags/list?n=1&last=a>; rel="next"; type="application/json", </v2/a/tags/list?n=2>; rel="prev"`
		if got := h.Get("Link"); got != want {
			t.Fatalf("实际 %q，期望 %q", got, want)
		}
	})

	t.Run("URI 内逗号不作为分隔符", func(t *testing.T) {
		h := http.Header{"Link": {`<https://registry.example.com/v2/a/tags/list?n=1&x=a,b>; rel="next"`}}
		if err := s.rewriteLinkHeader(base, h); err != nil {
			t.Fatal(err)
		}
		want := `</v2/a/tags/list?n=1&x=a,b>; rel="next"`
		if got := h.Get("Link"); got != want {
			t.Fatalf("实际 %q，期望 %q", got, want)
		}
	})

	t.Run("无尖括号的畸形项原样保留", func(t *testing.T) {
		h := http.Header{"Link": {`garbage; rel="next"`}}
		if err := s.rewriteLinkHeader(base, h); err != nil {
			t.Fatal(err)
		}
		if got := h.Get("Link"); got != `garbage; rel="next"` {
			t.Fatalf("畸形项应原样保留，实际 %q", got)
		}
	})

	t.Run("外域整份拒绝", func(t *testing.T) {
		h := http.Header{"Link": {`</v2/a>; rel="prev", <https://evil.example.com/v2/b>; rel="next"`}}
		if err := s.rewriteLinkHeader(base, h); err == nil {
			t.Fatal("外域 Link 必须被拒绝")
		}
	})

	t.Run("非 /v2/ 路径拒绝", func(t *testing.T) {
		h := http.Header{"Link": {`<https://registry.example.com/other>; rel="next"`}}
		if err := s.rewriteLinkHeader(base, h); err == nil {
			t.Fatal("非 /v2/ 路径必须被拒绝")
		}
	})

	t.Run("多条 Link 头值", func(t *testing.T) {
		h := http.Header{"Link": {
			`<https://registry.example.com/v2/a/tags/list?n=1>; rel="next"`,
			`<https://registry.example.com/v2/a/tags/list?n=2>; rel="last"`,
		}}
		if err := s.rewriteLinkHeader(base, h); err != nil {
			t.Fatal(err)
		}
		got := h.Values("Link")
		if len(got) != 2 || got[0] != `</v2/a/tags/list?n=1>; rel="next"` || got[1] != `</v2/a/tags/list?n=2>; rel="last"` {
			t.Fatalf("多条 Link 改写错误: %v", got)
		}
	})

	t.Run("URI 之外的文本逐字保留", func(t *testing.T) {
		// RFC 8288 允许 link-value 前后有可选空白；URI 之外的文本一律不改写。
		h := http.Header{"Link": {` </v2/a/tags/list?n=1&last=a> ; rel="next" , </v2/a/tags/list?n=2> ; rel="prev" `}}
		if err := s.rewriteLinkHeader(base, h); err != nil {
			t.Fatal(err)
		}
		want := ` </v2/a/tags/list?n=1&last=a> ; rel="next" , </v2/a/tags/list?n=2> ; rel="prev" `
		if got := h.Get("Link"); got != want {
			t.Fatalf("实际 %q，期望 %q", got, want)
		}
	})
}

// TestForwardNewRequestFailureReleasesLease：NewRequest 失败（这里是客户端侧的
// max_request_bytes 更小）时不得泄漏缓冲租约。
func TestForwardNewRequestFailureReleasesLease(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	defer upstream.Close()

	srv := newTestServerWithTLS(t, upstream)
	// 代理层上限更大，让请求体先被缓冲成功；客户端侧更小，使 NewRequest 拒绝。
	srv.cfg.Upload.MaxRequestBytes = 16 << 20
	client, err := registry.NewClient(registry.Options{
		BaseURL:  upstreamURL(t, upstream),
		MaxBytes: 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.client = client
	proxySrv := httptest.NewServer(srv.Handler())
	defer proxySrv.Close()

	body := io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("x"), 4096)))
	req, err := http.NewRequest(http.MethodPut, proxySrv.URL+"/v2/repo/manifests/big", body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("期望 413，实际 %d", resp.StatusCode)
	}
	waitLeaseHeld(t, srv, 0)
}

// upstreamURL 解析 httptest 服务器的 URL。
func upstreamURL(t *testing.T, s *httptest.Server) *url.URL {
	t.Helper()
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// TestRelayUpstreamErrorDropsLink：错误响应也不得泄漏上游 Link 地址。
func TestRelayUpstreamErrorDropsLink(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.relayUpstreamError(rec, &http.Response{
		StatusCode: http.StatusServiceUnavailable,
		Header: http.Header{
			"Link": {`<https://registry.example.com/v2/a/tags/list?n=1>; rel="next"`},
		},
		Body: io.NopCloser(strings.NewReader("boom")),
	})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("期望 503，实际 %d", rec.Code)
	}
	for _, v := range rec.Header().Values("Link") {
		if strings.Contains(v, "registry.example.com") {
			t.Fatalf("错误响应不得泄漏上游 Link: %s", v)
		}
	}
	if got := rec.Header().Get("Content-Length"); got != "4" {
		t.Fatalf("Content-Length 应为 4，实际 %q", got)
	}
}

// TestRelayBodyAbortsOnUpstreamError：上游读失败且客户端未断开时必须中止（panic
// http.ErrAbortHandler）；客户端已断开时不得 panic。
func TestRelayBodyAbortsOnUpstreamError(t *testing.T) {
	t.Run("上游失败中止下游", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/v2/repo/blobs/x", nil)
		defer func() {
			v := recover()
			if v != http.ErrAbortHandler {
				t.Fatalf("应 panic http.ErrAbortHandler，实际 %v", v)
			}
		}()
		relayBody(rec, req, iotest.ErrReader(errors.New("boom")))
		t.Fatal("未触发中止")
	})

	t.Run("客户端已断开不 panic", func(t *testing.T) {
		rec := httptest.NewRecorder()
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // 客户端断开：ctx 已取消
		req := httptest.NewRequest(http.MethodGet, "/v2/repo/blobs/x", nil).WithContext(ctx)
		relayBody(rec, req, iotest.ErrReader(errors.New("boom"))) // 不应 panic
	})

	t.Run("正常读完不 panic", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/v2/repo/blobs/x", nil)
		relayBody(rec, req, strings.NewReader("ok"))
		if rec.Body.String() != "ok" {
			t.Fatalf("转发内容错误: %q", rec.Body.String())
		}
	})
}

// newLocalizerServer 构造只用于 URL 改写断言的服务器（需要真实的 LocationChecker）。
func newLocalizerServer(t *testing.T, base *url.URL) *Server {
	t.Helper()
	client, err := registry.NewClient(registry.Options{BaseURL: base, MaxBytes: 1024})
	if err != nil {
		t.Fatalf("创建上游客户端失败: %v", err)
	}
	return &Server{client: client}
}

// 引号内的逗号不是分隔符。
func TestSplitLinkItemsQuotedComma(t *testing.T) {
	items := splitLinkItems(`</a>; title="x,y", </b>; rel="next"`)
	if len(items) != 2 {
		t.Fatalf("应拆成 2 项，实际 %d：%+v", len(items), items)
	}
	if items[0].text != `</a>; title="x,y"` || items[0].sep != ", " {
		t.Fatalf("第一项错误: %+v", items[0])
	}
	if items[1].text != `</b>; rel="next"` || items[1].sep != "" {
		t.Fatalf("第二项错误: %+v", items[1])
	}
}
