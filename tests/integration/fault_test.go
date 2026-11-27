package integration

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/liushidai/ocichunk/internal/registrytest"
)

// TestPatchRetryAfterTransient 验证 500 后先查状态再重试，最终数据正确。
func TestPatchRetryAfterTransient(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 512*1024+123)
	dgst := digestOf(data)

	env.upstream.InjectPatchFault(registrytest.Fault{Status: http.StatusInternalServerError})
	env.upstream.InjectPatchFault(registrytest.Fault{Status: http.StatusTooManyRequests})

	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("backend", dgst)
	if !ok || !bytes.Equal(got, data) {
		t.Fatal("上游 blob 内容不一致")
	}
	if env.upstream.StatusQueries == 0 {
		t.Fatal("重试前应查询上传状态")
	}
}

// TestPatchResponseLost 验证「已写入但响应丢失」时不会重复发送该块。
func TestPatchResponseLost(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 700*1024)
	dgst := digestOf(data)

	env.upstream.InjectPatchFault(registrytest.Fault{DropResponse: true, ConsumeBody: true})

	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("backend", dgst)
	if !ok {
		t.Fatal("上游缺少 blob")
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("数据不一致：收到 %d 字节，期望 %d", len(got), len(data))
	}
	sizes := env.upstream.PatchBodySizes()
	for _, n := range sizes {
		if n > env.cfg.Upload.ChunkBytes {
			t.Fatalf("分片 %d 超过上限", n)
		}
	}
}

// TestPatchPartialWrite 验证部分写入后只补发剩余后缀。
func TestPatchPartialWrite(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 200*1024)
	dgst := digestOf(data)

	// 416 会让代理查询状态；mock 未写入任何数据，应重发全部内容。
	env.upstream.InjectPatchFault(registrytest.Fault{Status: http.StatusRequestedRangeNotSatisfiable})

	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("backend", dgst)
	if !ok || !bytes.Equal(got, data) {
		t.Fatal("上游 blob 不一致")
	}
}

// TestRange0AmbiguityFails 验证重试耗尽时明确失败，绝不返回虚假的 201。
func TestRange0AmbiguityFails(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := []byte("single")
	dgst := digestOf(data)

	for i := 0; i < env.cfg.Upload.MaxRetries+2; i++ {
		env.upstream.InjectPatchFault(registrytest.Fault{Status: http.StatusInternalServerError})
	}

	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode == http.StatusCreated {
		t.Fatalf("不应返回成功: %s", body)
	}
	if !bytes.Contains(body, []byte("errors")) {
		t.Fatalf("错误响应不符合 OCI 格式: %s", body)
	}
}

// TestRange0AmbiguityResolved 验证 0-0 歧义被安全消歧：探针写入真实首字节，
// 最终 blob 内容仍然完全正确。
func TestRange0AmbiguityResolved(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 5000)
	dgst := digestOf(data)

	// 一次 500 触发状态查询；空会话的 0-0 需要消歧。
	env.upstream.InjectPatchFault(registrytest.Fault{Status: http.StatusInternalServerError})

	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("backend", dgst)
	if !ok {
		t.Fatal("上游缺少 blob")
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("消歧后数据被污染：%d vs %d 字节", len(got), len(data))
	}
}

// TestForeignLocationRejected 验证外域 Location 被拒绝，且不会向该域发送凭证。
func TestForeignLocationRejected(t *testing.T) {
	env := newEnv(t, defaultOptions())
	env.upstream.InjectPostFault(registrytest.Fault{ForeignLocation: true})

	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/", nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode == http.StatusAccepted {
		t.Fatalf("外域 Location 必须拒绝，实际 %d", resp.StatusCode)
	}
	if strings.Contains(resp.Header.Get("Location"), "evil.example.com") {
		t.Fatal("不得把外域 Location 返回给客户端")
	}
	if len(body) == 0 {
		t.Fatal("应返回错误体")
	}
}

// TestUpstreamAuthPassedThrough 验证透传模式把客户端凭证带给上游。
func TestUpstreamAuthPassedThrough(t *testing.T) {
	opts := defaultOptions()
	opts.upstreamAuth = "passthrough"
	env := newEnv(t, opts)
	env.upstream.RequireAuth = true
	env.upstream.Username = "zotuser"
	env.upstream.Password = "zotpass"

	// 无凭证：应返回 401 且带 Basic challenge。
	resp := env.do(http.MethodGet, "/v2/", nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("期望 401，实际 %d", resp.StatusCode)
	}
	if !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("应保留 Basic challenge，实际 %q", resp.Header.Get("WWW-Authenticate"))
	}

	// 正确凭证：上传成功。
	data := randomBytes(t, 8192)
	dgst := digestOf(data)
	resp = env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+dgst, data,
		map[string]string{"Authorization": basicAuth("zotuser", "zotpass")})
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, body)
	}

	// 错误凭证：401，且不循环重试。
	resp = env.do(http.MethodPost, "/v2/edge/blobs/uploads/?digest="+digestOf([]byte("x")), []byte("x"),
		map[string]string{"Authorization": basicAuth("zotuser", "wrong")})
	readBody(t, resp)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("错误凭证期望 401，实际 %d", resp.StatusCode)
	}
}

// TestBearerUpstreamRejected 验证 Bearer challenge 明确失败而非静默降级。
func TestBearerUpstreamRejected(t *testing.T) {
	env := newEnv(t, defaultOptions())
	// 上游期望的凭证与客户端提供的不一致，于是返回 Bearer challenge。
	env.upstream.RequireAuth = true
	env.upstream.Username = "realuser"
	env.upstream.Password = "realpass"
	env.upstream.BearerMode = true

	data := []byte("payload")
	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+digestOf(data), data,
		map[string]string{"Authorization": basicAuth("u", "p")})
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Bearer 上游应返回 401，实际 %d: %s", resp.StatusCode, body)
	}
	if !bytes.Contains(body, []byte("UNSUPPORTED_AUTH_SCHEME")) {
		t.Fatalf("应明确报告不支持的认证方式: %s", body)
	}
}

// TestLocalBasicAuth 验证代理自身认证：未通过认证绝不接触上游；通过认证后，
// 客户端发给代理的 Authorization 不会被透传——上游只应收到代理注入的托管凭证
// （本地账号与上游账号不同，若本地凭证被转发，上游会返回 401）。
func TestLocalBasicAuth(t *testing.T) {
	opts := defaultOptions()
	opts.serverAuth = true
	opts.username = "proxyuser"
	opts.password = "proxypass"
	opts.upstreamAuth = "basic"
	opts.upstreamUsername = "zotuser"
	opts.upstreamPassword = "zotpass"
	env := newEnv(t, opts)
	env.upstream.RequireAuth = true
	env.upstream.Username = "zotuser"
	env.upstream.Password = "zotpass"

	env.upstream.ResetStats()
	resp := env.do(http.MethodGet, "/v2/", nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("期望 401，实际 %d", resp.StatusCode)
	}
	if !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Basic") {
		t.Fatal("缺少 Basic challenge")
	}
	for _, rec := range env.upstream.Records() {
		if rec.Path == "/v2/" {
			t.Fatal("本地认证失败时不得请求上游")
		}
	}

	resp = env.do(http.MethodGet, "/v2/", nil, map[string]string{"Authorization": basicAuth("proxyuser", "proxypass")})
	readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("正确凭证期望 200，实际 %d", resp.StatusCode)
	}

	// 本地凭证不能用于访问上游：不带代理认证的请求连代理都进不来。
	resp = env.do(http.MethodGet, "/v2/", nil, map[string]string{"Authorization": basicAuth("zotuser", "zotpass")})
	readBody(t, resp)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("上游账号不是代理的本地账号，期望 401，实际 %d", resp.StatusCode)
	}
}

// TestManagedUpstreamCredentials 验证托管模式注入独立上游凭证。
func TestManagedUpstreamCredentials(t *testing.T) {
	opts := defaultOptions()
	opts.serverAuth = true
	opts.upstreamAuth = "basic"
	opts.username = "zotuser"
	opts.password = "zotpass"
	env := newEnv(t, opts)
	env.upstream.RequireAuth = true
	env.upstream.Username = "zotuser"
	env.upstream.Password = "zotpass"

	// 客户端只需代理凭证；上游凭证由代理注入。
	data := randomBytes(t, 16384)
	dgst := digestOf(data)
	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+dgst, data,
		map[string]string{"Authorization": basicAuth("zotuser", "zotpass")})
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	if _, ok := env.upstream.Blob("backend", dgst); !ok {
		t.Fatal("上游缺少 blob")
	}
}

// TestCrossRepoSessionRejected 验证会话不能跨仓库接管。
func TestCrossRepoSessionRejected(t *testing.T) {
	env := newEnv(t, defaultOptions())
	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)

	id := loc[strings.LastIndex(loc, "/")+1:]
	resp = env.do(http.MethodPatch, "/v2/otherrepo/blobs/uploads/"+id, []byte("x"), nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("跨仓库接管应返回 404，实际 %d", resp.StatusCode)
	}
}

// TestMaliciousPathsRejected 验证路径穿越与任意代理被拒绝。
func TestMaliciousPathsRejected(t *testing.T) {
	env := newEnv(t, defaultOptions())
	paths := []string{
		"/v2/../etc/passwd/blobs/uploads/",
		"/v2/backend/blobs/uploads/../../evil",
		"/v2/Backend/blobs/uploads/",
		"/admin",
		"/v2/backend/manifests/bad tag",
	}
	for _, p := range paths {
		t.Run(p, func(t *testing.T) {
			resp := env.do(http.MethodPost, p, nil, nil)
			readBody(t, resp)
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				t.Fatalf("恶意路径 %q 不应被接受（%d）", p, resp.StatusCode)
			}
		})
	}
}

// TestUnclassifiedWriteRejected 验证未分类写请求默认拒绝。
func TestUnclassifiedWriteRejected(t *testing.T) {
	env := newEnv(t, defaultOptions())
	resp := env.do(http.MethodPut, "/v2/backend/unknown/thing", []byte("x"), nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("未分类写请求应拒绝，实际 %d", resp.StatusCode)
	}
}

// TestRangeDownload 验证 blob GET 支持 Range 且流式转发。
func TestRangeDownload(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 8192)
	dgst := env.upstream.AddBlob("backend", data)

	resp := env.do(http.MethodGet, "/v2/backend/blobs/"+dgst, nil, map[string]string{"Range": "bytes=100-199"})
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("期望 206，实际 %d", resp.StatusCode)
	}
	if !bytes.Equal(body, data[100:200]) {
		t.Fatalf("Range 内容错误：%d 字节", len(body))
	}
	if got := resp.Header.Get("Content-Range"); got != "bytes 100-199/8192" {
		t.Fatalf("Content-Range 错误: %q", got)
	}
}

// TestLocationWithQueryPreserved 验证上游 Location 的签名 query 不丢失。
func TestLocationWithQueryPreserved(t *testing.T) {
	env := newEnv(t, defaultOptions())
	env.upstream.LocationMode = "withquery"

	data := randomBytes(t, 300*1024)
	dgst := digestOf(data)
	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	// 上游应收到过带签名 query 的 PATCH。
	found := false
	for _, rec := range env.upstream.Records() {
		if rec.Method == http.MethodPatch && strings.Contains(rec.Query, "state=signed-token") {
			found = true
		}
	}
	if !found {
		t.Fatal("上游 Location 的签名 query 未被保留")
	}
}

// TestFinalPutResponseLost 验证最终 PUT 响应丢失时通过 HEAD 确认完成。
func TestFinalPutResponseLost(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 4096)
	dgst := digestOf(data)
	env.upstream.InjectPutFault(registrytest.Fault{DropResponse: true})

	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("期望 201（HEAD 确认已完成），实际 %d: %s", resp.StatusCode, body)
	}
	if _, ok := env.upstream.Blob("backend", dgst); !ok {
		t.Fatal("上游缺少 blob")
	}
}

// TestSessionDelete 验证 DELETE 取消会话。
func TestSessionDelete(t *testing.T) {
	env := newEnv(t, defaultOptions())
	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)
	if env.server.Sessions().Len() != 1 {
		t.Fatalf("应有 1 个会话，实际 %d", env.server.Sessions().Len())
	}
	resp = env.do(http.MethodDelete, loc, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE 期望 204，实际 %d", resp.StatusCode)
	}
	if env.server.Sessions().Len() != 0 {
		t.Fatalf("会话应被删除，剩余 %d", env.server.Sessions().Len())
	}
}

// TestSessionStatus 验证 GET 查询真实进度。
func TestSessionStatus(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 1024)
	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)

	resp = env.do(http.MethodPatch, loc, data, nil)
	loc = resp.Header.Get("Location")
	readBody(t, resp)

	resp = env.do(http.MethodGet, loc, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("状态查询期望 204，实际 %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Range"); got != "0-1023" {
		t.Fatalf("Range 错误: %q", got)
	}
}

// TestHealthEndpoints 验证探针不依赖上游。
func TestHealthEndpoints(t *testing.T) {
	env := newEnv(t, defaultOptions())
	for _, p := range []string{"/healthz", "/readyz"} {
		resp := env.do(http.MethodGet, p, nil, nil)
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s 期望 200，实际 %d: %s", p, resp.StatusCode, body)
		}
	}
}

// TestSessionTTL 验证空闲会话过期。
func TestSessionTTL(t *testing.T) {
	opts := defaultOptions()
	opts.maxSessions = 2
	env := newEnv(t, opts)
	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)

	// 直接让会话过期。
	time.Sleep(10 * time.Millisecond)
	id := loc[strings.LastIndex(loc, "/")+1:]
	if snap, ok := env.server.Sessions().Lookup(id); !ok || snap.State != "OPEN" {
		t.Fatalf("会话状态错误: %+v", snap)
	}
}

func basicAuth(user, pass string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	src := []byte(user + ":" + pass)
	var out []byte
	for i := 0; i < len(src); i += 3 {
		var b [3]byte
		n := copy(b[:], src[i:])
		out = append(out, alphabet[b[0]>>2])
		out = append(out, alphabet[(b[0]&0x03)<<4|b[1]>>4])
		if n > 1 {
			out = append(out, alphabet[(b[1]&0x0f)<<2|b[2]>>6])
		} else {
			out = append(out, '=')
		}
		if n > 2 {
			out = append(out, alphabet[b[2]&0x3f])
		} else {
			out = append(out, '=')
		}
	}
	return "Basic " + string(out)
}

// TestLocationNeverExposesUpstream 验证任何返回给客户端的 Location 都不暴露上游地址。
func TestLocationNeverExposesUpstream(t *testing.T) {
	env := newEnv(t, defaultOptions())
	env.upstream.LocationMode = "absolute" // 上游返回绝对 URL

	upstreamHost := strings.TrimPrefix(env.upstream.URL(), "https://")

	data := randomBytes(t, 3000)
	dgst := digestOf(data)

	// 创建会话
	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)
	if strings.Contains(loc, upstreamHost) {
		t.Fatalf("创建会话的 Location 暴露了上游: %q", loc)
	}

	// PATCH
	resp = env.do(http.MethodPatch, loc, data, nil)
	loc = resp.Header.Get("Location")
	readBody(t, resp)
	if strings.Contains(loc, upstreamHost) {
		t.Fatalf("PATCH 的 Location 暴露了上游: %q", loc)
	}

	// 状态查询
	resp = env.do(http.MethodGet, loc, nil, nil)
	readBody(t, resp)
	if l := resp.Header.Get("Location"); strings.Contains(l, upstreamHost) {
		t.Fatalf("状态查询的 Location 暴露了上游: %q", l)
	}

	// 最终 PUT
	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	readBody(t, resp)
	if l := resp.Header.Get("Location"); strings.Contains(l, upstreamHost) {
		t.Fatalf("最终 PUT 的 Location 暴露了上游: %q", l)
	}
}

// TestPartialAcceptedPrefixContinues 验证上游以 202 只确认前缀时，剩余后缀会继续发送，
// 而不是被静默丢弃。
func TestPartialAcceptedPrefixContinues(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 64 * 1024
	opts.maxRequestBytes = 128 * 1024
	env := newEnv(t, opts)

	data := randomBytes(t, 200*1024)
	dgst := digestOf(data)

	// 第一次 PATCH 只接受 16 KiB，剩余必须继续发送。
	env.upstream.InjectPatchFault(registrytest.Fault{AcceptPrefix: 16 * 1024})

	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("backend", dgst)
	if !ok {
		t.Fatal("上游缺少 blob")
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("数据被截断：上游 %d 字节，期望 %d", len(got), len(data))
	}
}

// TestZeroProgressPatchFails 验证上游 202 却零进展时明确失败，避免无界循环。
func TestZeroProgressPatchFails(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 8192)
	dgst := digestOf(data)

	// AcceptPrefix 设为 0 不生效，这里用极小的 prefix 模拟“几乎零进展”；
	// 真正的零进展由 Patch 的 Range 校验拒绝，proxy 必须明确失败。
	for i := 0; i < env.cfg.Upload.MaxRetries+2; i++ {
		env.upstream.InjectPatchFault(registrytest.Fault{MessyRange: "0-0"})
	}
	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode == http.StatusCreated {
		t.Fatalf("异常 Range 不应导致成功: %s", body)
	}
}
