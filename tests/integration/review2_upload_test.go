package integration

import (
	"bytes"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/liushidai/ocichunk/internal/registrytest"
)

// 本文件覆盖建会话超时、上传范围校验、会话配额与认证响应。

// upstreamCreatePosts 统计上游收到的「创建上传会话」POST 数量（plain 与 mount 回退都算）。
func upstreamCreatePosts(env *testEnv) int {
	n := 0
	for _, rec := range env.upstream.Records() {
		if rec.Method == http.MethodPost && strings.HasSuffix(rec.Path, "/blobs/uploads/") {
			n++
		}
	}
	return n
}

// upstreamDeletes 统计上游收到的上传会话 DELETE 数量。
func upstreamDeletes(env *testEnv) int {
	n := 0
	for _, rec := range env.upstream.Records() {
		if rec.Method == http.MethodDelete && strings.Contains(rec.Path, "/blobs/uploads/") {
			n++
		}
	}
	return n
}

// patchBlocker 让上游把下一个 PATCH 阻塞在 Hook 中，用于制造「会话正忙」。
type patchBlocker struct {
	started     chan struct{}
	release     chan struct{}
	once        sync.Once
	releaseOnce sync.Once
}

// blockFirstPatch 注册 Hook：第一个 PATCH 在 Hook 内阻塞，直到 release。
// Hook 返回 false，因此阻塞结束后 mock 仍会按正常路径处理该 PATCH。
func blockFirstPatch(env *testEnv) *patchBlocker {
	b := &patchBlocker{started: make(chan struct{}), release: make(chan struct{})}
	env.upstream.Hook = func(w http.ResponseWriter, req *http.Request) bool {
		if req.Method == http.MethodPatch {
			b.once.Do(func() {
				close(b.started)
				<-b.release
			})
		}
		return false
	}
	return b
}

// waitStarted 等待上游开始处理被阻塞的 PATCH。
func (b *patchBlocker) waitStarted(t *testing.T) {
	t.Helper()
	select {
	case <-b.started:
	case <-time.After(5 * time.Second):
		t.Fatal("上游未开始处理 PATCH")
	}
}

// unblock 放行被阻塞的 PATCH（可重复调用）。
func (b *patchBlocker) unblock() {
	b.releaseOnce.Do(func() { close(b.release) })
}

// sendPatchAsync 在后台发送 PATCH，返回响应通道与错误通道。
func sendPatchAsync(env *testEnv, loc string, body []byte, headers map[string]string) (<-chan *http.Response, <-chan error) {
	resCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		req, err := http.NewRequest(http.MethodPatch, env.proxy.URL+loc, bytes.NewReader(body))
		if err != nil {
			errCh <- err
			return
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		req.ContentLength = int64(len(body))
		resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
		if err != nil {
			errCh <- err
			return
		}
		resCh <- resp
	}()
	return resCh, errCh
}

// 复审问题 2：普通建会话的上游调用必须受 request_timeout 约束。
func TestReview2PlainSessionRespectsRequestTimeout(t *testing.T) {
	opts := defaultOptions()
	opts.requestTimeout = 30 * time.Millisecond
	env := newEnv(t, opts)
	env.upstream.InjectPostFault(registrytest.Fault{Delay: 300 * time.Millisecond})

	resp := env.do(http.MethodPost, "/v2/timeout/blobs/uploads/", nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("上游超时创建会话期望 504，实际 %d: %s", resp.StatusCode, body)
	}
	if !bytes.Contains(body, []byte(`"code":"TIMEOUT"`)) {
		t.Fatalf("应返回 TIMEOUT 错误码: %s", body)
	}
	if n := env.server.Sessions().Len(); n != 0 {
		t.Fatalf("超时不得留下本地会话，实际 %d", n)
	}
}

// 复审问题 2 对照：延迟在上限内时仍正常创建会话。
func TestReview2PlainSessionWithinTimeoutSucceeds(t *testing.T) {
	opts := defaultOptions()
	opts.requestTimeout = 500 * time.Millisecond
	env := newEnv(t, opts)
	env.upstream.InjectPostFault(registrytest.Fault{Delay: 10 * time.Millisecond})

	resp := env.do(http.MethodPost, "/v2/timeout/blobs/uploads/", nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("上限内的建会话期望 202，实际 %d: %s", resp.StatusCode, body)
	}
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "/v2/timeout/blobs/uploads/") {
		t.Fatalf("Location 未本地化: %q", loc)
	}
	if got := resp.Header.Get("Range"); got != "0-0" {
		t.Fatalf("初始 Range 期望 0-0，实际 %q", got)
	}
}

// 复审问题 7：PATCH 声明了 Content-Range 但请求体长度不符时必须拒绝，且不得触碰上游。
func TestReview2PatchDeclaredLengthMismatchRejected(t *testing.T) {
	env := newEnv(t, defaultOptions())
	resp := env.do(http.MethodPost, "/v2/range/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)
	id := loc[strings.LastIndex(loc, "/")+1:]

	resp = env.do(http.MethodPatch, loc, []byte("abc"), map[string]string{
		"Content-Type":  "application/octet-stream",
		"Content-Range": "0-9",
	})
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("声明 10 字节但只发 3 字节期望 416，实际 %d: %s", resp.StatusCode, body)
	}
	if _, ok := env.server.Sessions().Lookup(id); !ok {
		t.Fatal("416 属于可恢复错误，会话必须保留")
	}
	for _, rec := range env.upstream.Records() {
		if rec.Method == http.MethodPatch {
			t.Fatalf("长度不符的 PATCH 不得转发到上游: %+v", rec)
		}
	}
}

// 复审问题 7 对照：声明长度与请求体一致时正常接受。
func TestReview2PatchDeclaredLengthMatchAccepted(t *testing.T) {
	env := newEnv(t, defaultOptions())
	resp := env.do(http.MethodPost, "/v2/range/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)

	data := randomBytes(t, 10)
	resp = env.do(http.MethodPatch, loc, data, map[string]string{
		"Content-Type":  "application/octet-stream",
		"Content-Range": "0-9",
	})
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("期望 202，实际 %d: %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Range"); got != "0-9" {
		t.Fatalf("Range 期望 0-9，实际 %q", got)
	}
}

// 复审问题 7：未知长度（chunked）PATCH 以声明长度为准备。
// 注意「上游不得收到 PATCH」这一断言依赖流式层在已知声明长度时先校验字节数；
// 若不满足，属另一条车道的范围。
func TestReview2ChunkedPatchTruncatedRejected(t *testing.T) {
	env := newEnv(t, defaultOptions())
	resp := env.do(http.MethodPost, "/v2/range/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)
	id := loc[strings.LastIndex(loc, "/")+1:]
	env.upstream.ResetStats()

	req, err := http.NewRequest(http.MethodPatch, env.proxy.URL+loc, chunkedReader{bytes.NewReader([]byte("abc"))})
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Range", "0-9")
	resp, err = env.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("声明 10 字节但只发 3 字节（chunked）期望 400，实际 %d: %s", resp.StatusCode, body)
	}
	if _, ok := env.server.Sessions().Lookup(id); !ok {
		t.Fatal("请求体截断属于客户端错误，会话必须保留")
	}
	for _, rec := range env.upstream.Records() {
		if rec.Method == http.MethodPatch {
			t.Fatalf("声明长度不足的请求体不得转发到上游: %+v", rec)
		}
	}
}

// 复审问题 7：PUT 同样校验声明长度，不符时 416 且会话保留。
func TestReview2PutDeclaredLengthMismatchRejected(t *testing.T) {
	env := newEnv(t, defaultOptions())
	resp := env.do(http.MethodPost, "/v2/range/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)
	id := loc[strings.LastIndex(loc, "/")+1:]
	dgst := digestOf([]byte("abc"))

	resp = env.do(http.MethodPut, loc+"?digest="+dgst, []byte("abc"), map[string]string{
		"Content-Type":  "application/octet-stream",
		"Content-Range": "0-9",
	})
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("声明 10 字节但只发 3 字节期望 416，实际 %d: %s", resp.StatusCode, body)
	}
	if _, ok := env.server.Sessions().Lookup(id); !ok {
		t.Fatal("416 属于可恢复错误，会话必须保留")
	}
}

// 复审问题 10：本地会话已满且被占用时，普通建会话必须在上游之前被拒绝。
func TestReview2PlainSessionRejectedBeforeUpstream(t *testing.T) {
	opts := defaultOptions()
	opts.maxSessions = 1
	env := newEnv(t, opts)

	resp := env.do(http.MethodPost, "/v2/limited/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("首个会话期望 202，实际 %d", resp.StatusCode)
	}

	data := randomBytes(t, 1000)
	blocker := blockFirstPatch(env)
	defer blocker.unblock()
	resCh, errCh := sendPatchAsync(env, loc, data, nil)
	blocker.waitStarted(t)

	for i := 0; i < 3; i++ {
		resp = env.do(http.MethodPost, "/v2/limited/blobs/uploads/", nil, nil)
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("满载时建会话期望 503，实际 %d: %s", resp.StatusCode, body)
		}
		if !bytes.Contains(body, []byte(`"code":"TOO_BUSY"`)) {
			t.Fatalf("应返回 TOO_BUSY: %s", body)
		}
	}
	if got := upstreamCreatePosts(env); got != 1 {
		t.Fatalf("本地拒绝时不得再创建上游会话，实际上游创建 %d 个", got)
	}

	// 释放后原会话仍可继续完成上传。
	blocker.unblock()
	select {
	case err := <-errCh:
		t.Fatalf("阻塞的 PATCH 失败: %v", err)
	case resp = <-resCh:
	}
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("放行后的 PATCH 期望 202，实际 %d: %s", resp.StatusCode, body)
	}
	dgst := digestOf(data)
	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("原会话 PUT 期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	if got, ok := env.upstream.Blob("limited", dgst); !ok || !bytes.Equal(got, data) {
		t.Fatal("最终 blob 不一致")
	}
}

// 复审问题 10：满载状态下单次 POST 也必须先被本地拒绝，不得创建上游会话。
func TestReview2SinglePostRejectedBeforeUpstream(t *testing.T) {
	opts := defaultOptions()
	opts.maxSessions = 1
	env := newEnv(t, opts)

	resp := env.do(http.MethodPost, "/v2/limited/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)

	blocker := blockFirstPatch(env)
	defer blocker.unblock()
	resCh, errCh := sendPatchAsync(env, loc, randomBytes(t, 1000), nil)
	blocker.waitStarted(t)

	before := upstreamCreatePosts(env)
	for i := 0; i < 3; i++ {
		data := randomBytes(t, 512+i)
		resp = env.do(http.MethodPost, "/v2/limited/blobs/uploads/?digest="+digestOf(data), data, nil)
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("满载时单次 POST 期望 503，实际 %d: %s", resp.StatusCode, body)
		}
		if !bytes.Contains(body, []byte(`"code":"TOO_BUSY"`)) {
			t.Fatalf("应返回 TOO_BUSY: %s", body)
		}
	}
	if got := upstreamCreatePosts(env); got != before {
		t.Fatalf("被本地拒绝的单次 POST 不得创建上游会话: 之前 %d，之后 %d", before, got)
	}

	blocker.unblock()
	select {
	case err := <-errCh:
		t.Fatalf("阻塞的 PATCH 失败: %v", err)
	case resp = <-resCh:
	}
	readBody(t, resp)
}

// 复审问题 10：mount 回退时若本地名额不足，必须取消刚创建的上游会话。
func TestReview2MountFallbackCancelsUpstreamWhenBusy(t *testing.T) {
	opts := defaultOptions()
	opts.maxSessions = 1
	env := newEnv(t, opts)

	resp := env.do(http.MethodPost, "/v2/limited/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)

	blocker := blockFirstPatch(env)
	defer blocker.unblock()
	resCh, errCh := sendPatchAsync(env, loc, randomBytes(t, 1000), nil)
	blocker.waitStarted(t)

	missing := digestOf([]byte("absent"))
	resp = env.do(http.MethodPost, "/v2/limited/blobs/uploads/?mount="+missing+"&from=source", nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("满载时 mount 回退期望 503，实际 %d: %s", resp.StatusCode, body)
	}
	if got := upstreamDeletes(env); got == 0 {
		t.Fatal("本地接管失败时必须尽力取消上游会话（DELETE）")
	}

	blocker.unblock()
	select {
	case err := <-errCh:
		t.Fatalf("阻塞的 PATCH 失败: %v", err)
	case resp = <-resCh:
	}
	readBody(t, resp)
}

// 复审问题 10：上游最小分片超过代理上限时，必须取消上游会话且不留下本地会话。
func TestReview2ChunkMinConstraintCancelsUpstream(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 64 * KiB
	opts.maxRequestBytes = 64 * KiB
	env := newEnv(t, opts)
	env.upstream.InjectPostFault(registrytest.Fault{ChunkMin: 1 << 20})

	resp := env.do(http.MethodPost, "/v2/chunkmin/blobs/uploads/", nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("无法满足的最小分片期望 502，实际 %d: %s", resp.StatusCode, body)
	}
	if !bytes.Contains(body, []byte(`"code":"CHUNK_CONSTRAINT"`)) {
		t.Fatalf("应返回 CHUNK_CONSTRAINT: %s", body)
	}
	if got := upstreamDeletes(env); got == 0 {
		t.Fatal("接管失败时必须取消已创建的上游会话")
	}
	if n := env.server.Sessions().Len(); n != 0 {
		t.Fatalf("失败后不应留下本地会话，实际 %d", n)
	}
}

// 复审问题 10 护栏：满载且全部被占用时，503 之后本地会话数不超过上限。
func TestReview2TooBusyLeavesNoExtraSessions(t *testing.T) {
	opts := defaultOptions()
	opts.maxSessions = 1
	env := newEnv(t, opts)

	resp := env.do(http.MethodPost, "/v2/limited/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)

	blocker := blockFirstPatch(env)
	defer blocker.unblock()
	resCh, errCh := sendPatchAsync(env, loc, randomBytes(t, 1000), nil)
	blocker.waitStarted(t)

	for i := 0; i < 3; i++ {
		readBody(t, env.do(http.MethodPost, "/v2/limited/blobs/uploads/", nil, nil))
	}
	if n := env.server.Sessions().Len(); n > opts.maxSessions {
		t.Fatalf("本地会话数 %d 超过上限 %d", n, opts.maxSessions)
	}

	blocker.unblock()
	select {
	case err := <-errCh:
		t.Fatalf("阻塞的 PATCH 失败: %v", err)
	case resp = <-resCh:
	}
	readBody(t, resp)
}

// 复审问题 12：匿名可读、写入需 Basic 认证时，单次 POST 必须转告上游质询。
func TestReview2SinglePostRelaysBasicChallenge(t *testing.T) {
	t.Run("RequireAuth", func(t *testing.T) {
		env := newEnv(t, defaultOptions())
		env.upstream.RequireAuth = true
		env.upstream.Username = "zot"
		env.upstream.Password = "zot-secret"

		data := []byte("payload")
		resp := env.do(http.MethodPost, "/v2/anonauth/blobs/uploads/?digest="+digestOf(data), data, nil)
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("匿名写入期望 401，实际 %d: %s", resp.StatusCode, body)
		}
		if got := resp.Header.Get("WWW-Authenticate"); !strings.HasPrefix(got, "Basic ") {
			t.Fatalf("必须带回 Basic 质询，实际 %q", got)
		}
	})

	t.Run("HeadAnonymousWriteAuth", func(t *testing.T) {
		// 复现「HEAD 匿名放行（404）、建会话需认证」：修复前该路径返回 502 且无质询。
		env := newEnv(t, defaultOptions())
		env.upstream.Hook = func(w http.ResponseWriter, req *http.Request) bool {
			if req.Method == http.MethodHead && strings.Contains(req.URL.Path, "/blobs/") {
				w.WriteHeader(http.StatusNotFound)
				return true
			}
			if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/blobs/uploads/") {
				w.Header().Set("WWW-Authenticate", `Basic realm="zot"`)
				w.WriteHeader(http.StatusUnauthorized)
				return true
			}
			return false
		}

		data := []byte("payload")
		resp := env.do(http.MethodPost, "/v2/anonauth/blobs/uploads/?digest="+digestOf(data), data, nil)
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("匿名写入期望 401，实际 %d: %s", resp.StatusCode, body)
		}
		if got := resp.Header.Get("WWW-Authenticate"); !strings.HasPrefix(got, "Basic ") {
			t.Fatalf("必须带回 Basic 质询，实际 %q", got)
		}
	})
}

// 复审问题 12：会话式创建本就转告质询，且带正确凭证的正常路径不受影响。
func TestReview2SessionAuthChallengeAndSuccess(t *testing.T) {
	env := newEnv(t, defaultOptions())
	env.upstream.RequireAuth = true
	env.upstream.Username = "zot"
	env.upstream.Password = "zot-secret"

	resp := env.do(http.MethodPost, "/v2/anonauth/blobs/uploads/", nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("匿名建会话期望 401，实际 %d: %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("WWW-Authenticate"); !strings.HasPrefix(got, "Basic ") {
		t.Fatalf("必须带回 Basic 质询，实际 %q", got)
	}

	data := randomBytes(t, 4096)
	dgst := digestOf(data)
	resp = env.do(http.MethodPost, "/v2/anonauth/blobs/uploads/?digest="+dgst, data,
		map[string]string{"Authorization": basicAuth("zot", "zot-secret")})
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("带正确凭证的单次上传期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	if got, ok := env.upstream.Blob("anonauth", dgst); !ok || !bytes.Equal(got, data) {
		t.Fatal("正常路径上传的 blob 不一致")
	}
}

// 复审问题 12：上游 403 映射为 403 DENIED，而不是 401（避免客户端反复重试认证）。
func TestReview2UpstreamForbiddenOnCreateMapsToDenied(t *testing.T) {
	env := newEnv(t, defaultOptions())
	env.upstream.Hook = func(w http.ResponseWriter, req *http.Request) bool {
		if req.Method == http.MethodHead && strings.Contains(req.URL.Path, "/blobs/") {
			w.WriteHeader(http.StatusNotFound)
			return true
		}
		if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/blobs/uploads/") {
			w.WriteHeader(http.StatusForbidden)
			return true
		}
		return false
	}

	data := []byte("payload")
	resp := env.do(http.MethodPost, "/v2/denied/blobs/uploads/?digest="+digestOf(data), data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("上游 403 期望 403，实际 %d: %s", resp.StatusCode, body)
	}
	if !bytes.Contains(body, []byte(`"code":"DENIED"`)) {
		t.Fatalf("应返回 DENIED 错误码: %s", body)
	}
}

// 复审问题 12：Bearer 上游仍明确返回 401 不支持，且不透传 Bearer 质询。
func TestReview2BearerUpstreamStillUnsupported(t *testing.T) {
	env := newEnv(t, defaultOptions())
	env.upstream.RequireAuth = true
	env.upstream.Username = "realuser"
	env.upstream.Password = "realpass"
	env.upstream.BearerMode = true

	data := []byte("payload")
	resp := env.do(http.MethodPost, "/v2/bearer/blobs/uploads/?digest="+digestOf(data), data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Bearer 上游期望 401，实际 %d: %s", resp.StatusCode, body)
	}
	if !bytes.Contains(body, []byte("UNSUPPORTED_AUTH_SCHEME")) {
		t.Fatalf("应明确报告不支持的认证方式: %s", body)
	}
	if got := resp.Header.Get("WWW-Authenticate"); strings.Contains(strings.ToLower(got), "bearer") {
		t.Fatalf("不得透传 Bearer 质询，实际 %q", got)
	}
}
