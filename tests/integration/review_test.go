package integration

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/liushidai/ocichunk/internal/registrytest"
)

// 本文件覆盖请求体限制、上传恢复与会话归属等回归场景。

const (
	KiB = 1024
	MiB = 1024 * KiB
)

// chunkedReader 让 http.Client 以未知长度（Transfer-Encoding: chunked）发送 body。
type chunkedReader struct{ io.Reader }

func (chunkedReader) Close() error { return nil }

func manifestHeaders() map[string]string {
	return map[string]string{"Content-Type": "application/vnd.oci.image.manifest.v1+json"}
}

// upstreamManifestWrites 返回上游收到的 manifest 写请求数。
func upstreamManifestWrites(env *testEnv) int {
	n := 0
	for _, rec := range env.upstream.Records() {
		if rec.Method == http.MethodPut && strings.Contains(rec.Path, "/manifests/") {
			n++
		}
	}
	return n
}

// 审查 1：普通转发的写请求必须受 max_request_bytes 约束。
func TestForwardedBodyKnownLengthOverLimitRejected(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 16 * KiB
	opts.maxRequestBytes = 64 * KiB
	env := newEnv(t, opts)

	// 已知长度超限：必须返回 413，且上游不得收到该写请求。
	resp := env.do(http.MethodPut, "/v2/review/manifests/over", randomBytes(t, 100*KiB), manifestHeaders())
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("超限 Manifest 期望 413，实际 %d: %s", resp.StatusCode, body)
	}
	if !bytes.Contains(body, []byte("errors")) {
		t.Fatalf("错误响应不符合 OCI 格式: %s", body)
	}
	if got := upstreamManifestWrites(env); got != 0 {
		t.Fatalf("超限写请求不得发往上游，实际收到 %d 个", got)
	}
	if _, ok := env.upstream.Manifest("review", "over"); ok {
		t.Fatal("上游不应存下超限 Manifest")
	}

	// 恰好等于上限：合法请求必须字节原样转发。
	exact := randomBytes(t, 64*KiB)
	resp = env.do(http.MethodPut, "/v2/review/manifests/exact", exact, manifestHeaders())
	readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("等于上限的 Manifest 期望 201，实际 %d", resp.StatusCode)
	}
	if got, ok := env.upstream.Manifest("review", "exact"); !ok || !bytes.Equal(got, exact) {
		t.Fatal("合法 Manifest 未被原样转发")
	}
}

// 审查 1：未知长度（chunked）的转发请求必须先在有界缓冲中完整校验。
func TestForwardedBodyUnknownLengthBounded(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 16 * KiB
	opts.maxRequestBytes = 64 * KiB
	env := newEnv(t, opts)

	// 超限的 chunked 请求：转发前拒绝，上游一个字节都收不到。
	over := randomBytes(t, 100*KiB)
	req, err := http.NewRequest(http.MethodPut, env.proxy.URL+"/v2/review/manifests/chunked-over", chunkedReader{bytes.NewReader(over)})
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range manifestHeaders() {
		req.Header.Set(k, v)
	}
	resp, err := env.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("超限 chunked Manifest 期望 413，实际 %d: %s", resp.StatusCode, body)
	}
	if got := upstreamManifestWrites(env); got != 0 {
		t.Fatalf("超限 chunked 写请求不得发往上游，实际收到 %d 个", got)
	}

	// 上限内的 chunked 请求：以确定的 Content-Length 原样转发。
	within := randomBytes(t, 10*KiB)
	req, err = http.NewRequest(http.MethodPut, env.proxy.URL+"/v2/review/manifests/chunked-within", chunkedReader{bytes.NewReader(within)})
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range manifestHeaders() {
		req.Header.Set(k, v)
	}
	resp, err = env.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("上限内 chunked Manifest 期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	if got, ok := env.upstream.Manifest("review", "chunked-within"); !ok || !bytes.Equal(got, within) {
		t.Fatal("chunked Manifest 未被原样转发")
	}
	var forwarded bool
	for _, rec := range env.upstream.Records() {
		if rec.Method == http.MethodPut && strings.HasSuffix(rec.Path, "/chunked-within") {
			forwarded = true
			if rec.ContentLength != int64(len(within)) || rec.Length != int64(len(within)) {
				t.Fatalf("上游应以确定长度收到完整 body: 声明 %d，实际 %d，期望 %d",
					rec.ContentLength, rec.Length, len(within))
			}
		}
	}
	if !forwarded {
		t.Fatal("上限内的 chunked Manifest 应被转发")
	}
}

// rawRequest 通过原始 TCP 发送 HTTP/1.1 请求。halfClose 为 true 时，body 发送完后只关闭
// 写方向并读取响应，用于模拟客户端在声明长度内提前结束请求体。
func rawRequest(t *testing.T, addr, method, path string, headers map[string]string, body []byte, halfClose bool) (*http.Response, []byte) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s HTTP/1.1\r\nHost: %s\r\n", method, path, addr)
	for k, v := range headers {
		fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
	}
	sb.WriteString("\r\n")
	if _, err := conn.Write([]byte(sb.String())); err != nil {
		t.Fatal(err)
	}
	if len(body) > 0 {
		if _, err := conn.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if halfClose {
		if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("读取响应失败: %v", err)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("读取响应体失败: %v", err)
	}
	resp.Body.Close()
	return resp, data
}

func uploadHeaders(declared int) map[string]string {
	return map[string]string{
		"Content-Type":   "application/octet-stream",
		"Content-Length": strconv.Itoa(declared),
	}
}

// 审查 2：归属校验失败的 PUT / DELETE 不得删除上传会话，原持有者仍可继续上传。
func TestRejectedTerminationKeepsSession(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 5000)
	dgst := digestOf(data)

	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("创建会话期望 202，实际 %d", resp.StatusCode)
	}
	id := loc[strings.LastIndex(loc, "/")+1:]

	// 跨仓库 PUT：404，且会话必须保留。
	resp = env.do(http.MethodPut, "/v2/otherrepo/blobs/uploads/"+id+"?digest="+dgst, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("跨仓库 PUT 期望 404，实际 %d", resp.StatusCode)
	}
	if _, ok := env.server.Sessions().Lookup(id); !ok {
		t.Fatal("被拒绝的 PUT 不得删除会话")
	}

	// 跨仓库 DELETE：404，同样不得删除。
	resp = env.do(http.MethodDelete, "/v2/otherrepo/blobs/uploads/"+id, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("跨仓库 DELETE 期望 404，实际 %d", resp.StatusCode)
	}
	if _, ok := env.server.Sessions().Lookup(id); !ok {
		t.Fatal("被拒绝的 DELETE 不得删除会话")
	}

	// 错误的 Content-Range 属于可恢复的客户端错误：416，会话保留。
	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, map[string]string{"Content-Range": "99-98"})
	readBody(t, resp)
	if resp.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("非法 Content-Range 期望 416，实际 %d", resp.StatusCode)
	}
	if _, ok := env.server.Sessions().Lookup(id); !ok {
		t.Fatal("416 不得删除会话")
	}

	// 原持有者仍可继续上传并完成。
	resp = env.do(http.MethodPatch, loc, data, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("原持有者 PATCH 期望 202，实际 %d", resp.StatusCode)
	}
	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("原持有者 PUT 期望 201，实际 %d", resp.StatusCode)
	}
	if got, ok := env.upstream.Blob("backend", dgst); !ok || !bytes.Equal(got, data) {
		t.Fatal("最终 blob 不一致")
	}
}

// 审查 2：透传模式下，其他认证主体的 PUT / DELETE 被拒绝且不影响会话。
func TestRejectedTerminationFromOtherSubjectKeepsSession(t *testing.T) {
	env := newEnv(t, defaultOptions())
	owner := map[string]string{"Authorization": basicAuth("alice", "secret-a")}
	other := map[string]string{"Authorization": basicAuth("bob", "secret-b")}
	data := randomBytes(t, 3000)
	dgst := digestOf(data)

	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/", nil, owner)
	loc := resp.Header.Get("Location")
	readBody(t, resp)
	id := loc[strings.LastIndex(loc, "/")+1:]

	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, other)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("其他主体的 PUT 期望 404，实际 %d", resp.StatusCode)
	}
	if _, ok := env.server.Sessions().Lookup(id); !ok {
		t.Fatal("其他主体被拒绝的 PUT 不得删除会话")
	}

	resp = env.do(http.MethodDelete, loc, nil, other)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("其他主体的 DELETE 期望 404，实际 %d", resp.StatusCode)
	}
	if _, ok := env.server.Sessions().Lookup(id); !ok {
		t.Fatal("其他主体被拒绝的 DELETE 不得删除会话")
	}

	resp = env.do(http.MethodPatch, loc, data, owner)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("原主体 PATCH 期望 202，实际 %d", resp.StatusCode)
	}
	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, owner)
	readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("原主体 PUT 期望 201，实际 %d", resp.StatusCode)
	}
	if got, ok := env.upstream.Blob("backend", dgst); !ok || !bytes.Equal(got, data) {
		t.Fatal("最终 blob 不一致")
	}
}

// 审查 3：响应丢失后通过状态查询恢复时，必须保存最新上游 Location。
// 上游每次响应都轮换 Location，携带旧版本号的写请求会被拒绝。
func TestRecoveredChunkUpdatesLocation(t *testing.T) {
	cases := []struct {
		name   string
		inject func(*registrytest.Registry)
	}{
		{"首块响应丢失", func(up *registrytest.Registry) {
			up.InjectPatchFault(registrytest.Fault{DropResponse: true, ConsumeBody: true})
		}},
		{"后续块响应丢失", func(up *registrytest.Registry) {
			up.InjectPatchFault(registrytest.Fault{}) // 首块正常完成
			up.InjectPatchFault(registrytest.Fault{DropResponse: true, ConsumeBody: true})
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			opts := defaultOptions()
			opts.chunkBytes = 4 * KiB
			opts.maxRequestBytes = 8 * KiB
			env := newEnv(t, opts)
			env.upstream.LocationMode = "rotating"
			c.inject(env.upstream)

			data := randomBytes(t, 3*4*KiB+100) // 共 4 个分片
			dgst := digestOf(data)
			resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+dgst, data, nil)
			body := readBody(t, resp)
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, body)
			}
			got, ok := env.upstream.Blob("backend", dgst)
			if !ok || !bytes.Equal(got, data) {
				t.Fatalf("恢复后 blob 不一致：存在=%v 长度=%d 期望=%d", ok, len(got), len(data))
			}
			// 状态查询之后的所有上游写请求都必须携带当时最新的 Location 版本。
			if env.upstream.StatusQueries == 0 {
				t.Fatal("响应丢失后应先查询上传状态")
			}
			for _, rec := range env.upstream.Records() {
				if rec.Method == http.MethodPatch || rec.Method == http.MethodPut {
					if rec.Status == http.StatusBadRequest {
						t.Fatalf("上游写请求使用了过期的 Location: %+v", rec)
					}
				}
			}
		})
	}
}

// 审查 4：一字节分片恢复时，空会话的 Range 0-0 不能被当作「已写入 1 字节」。
func TestOneByteBlobRecovery(t *testing.T) {
	data := []byte{0x7f}
	dgst := digestOf(data)
	cases := []struct {
		name   string
		inject func(*registrytest.Registry)
	}{
		// 首次 PATCH 在写入前失败：上游会话仍为空，状态查询同样返回 0-0。
		{"写入前失败", func(up *registrytest.Registry) {
			up.InjectPatchFault(registrytest.Fault{Status: http.StatusInternalServerError})
		}},
		// 已写入但响应丢失：状态查询返回 0-0，此时应确认 1 字节。
		{"写入后响应丢失", func(up *registrytest.Registry) {
			up.InjectPatchFault(registrytest.Fault{DropResponse: true, ConsumeBody: true})
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := newEnv(t, defaultOptions())
			c.inject(env.upstream)
			resp := env.do(http.MethodPost, "/v2/edge/blobs/uploads/?digest="+dgst, data, nil)
			body := readBody(t, resp)
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, body)
			}
			got, ok := env.upstream.Blob("edge", dgst)
			if !ok || !bytes.Equal(got, data) {
				t.Fatalf("一字节 blob 不一致：存在=%v 内容=%x", ok, got)
			}
		})
	}
}

// 审查 5：客户端 body 在声明长度内提前结束时，残缺尾块不得被转发，也不得返回成功。
func TestTruncatedClientBodyRejected(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 4 * KiB
	opts.maxRequestBytes = 8 * KiB
	env := newEnv(t, opts)
	addr := env.proxy.Listener.Addr().String()

	declared := 10000 // 完整时应为 4096 + 4096 + 1808 三个分片
	full := randomBytes(t, declared)
	dgst := digestOf(full)

	// 会话式 PATCH：只发出 5000 字节（一个完整块 + 904 字节残缺尾块）。
	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)

	r, body := rawRequest(t, addr, http.MethodPatch, loc, uploadHeaders(declared), full[:5000], true)
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("截断的 PATCH 期望 400，实际 %d: %s", r.StatusCode, body)
	}
	// 完整块（4096 字节）已确认；残缺的 904 字节不得被转发。
	resp = env.do(http.MethodGet, loc, nil, nil)
	readBody(t, resp)
	if got := resp.Header.Get("Range"); got != "0-4095" {
		t.Fatalf("残缺尾块不得被转发，Range=%s", got)
	}
	// 会话仍然可用：客户端查询进度后从 4096 续传即可完成。
	resp = env.do(http.MethodPatch, loc, full[4096:], nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("续传 PATCH 期望 202，实际 %d", resp.StatusCode)
	}
	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT 期望 201，实际 %d", resp.StatusCode)
	}
	if got, ok := env.upstream.Blob("backend", dgst); !ok || !bytes.Equal(got, full) {
		t.Fatal("最终 blob 不一致")
	}

	// 截断发生在首个分片内：任何字节都不得转发。
	resp = env.do(http.MethodPost, "/v2/backend/blobs/uploads/", nil, nil)
	loc = resp.Header.Get("Location")
	readBody(t, resp)
	r, body = rawRequest(t, addr, http.MethodPatch, loc, uploadHeaders(declared), full[:100], true)
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("截断的首块期望 400，实际 %d: %s", r.StatusCode, body)
	}
	resp = env.do(http.MethodGet, loc, nil, nil)
	readBody(t, resp)
	if got := resp.Header.Get("Range"); got != "0-0" {
		t.Fatalf("截断的首块不得被转发，Range=%s", got)
	}

	// 单次 POST 截断：不得返回 201，上游不得产生 blob。
	other := digestOf(randomBytes(t, 1))
	r, body = rawRequest(t, addr, http.MethodPost,
		"/v2/backend/blobs/uploads/?digest="+other, uploadHeaders(declared), full[:5000], true)
	if r.StatusCode == http.StatusCreated {
		t.Fatalf("截断的单次 POST 不得成功: %s", body)
	}
	if _, ok := env.upstream.Blob("backend", other); ok {
		t.Fatal("截断的单次 POST 不得在上游产生 blob")
	}

	// 对照：正常短尾块仍然被当作合法数据。
	resp = env.do(http.MethodPost, "/v2/backend/blobs/uploads/", nil, nil)
	loc = resp.Header.Get("Location")
	readBody(t, resp)
	resp = env.do(http.MethodPatch, loc, full[:100], nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted || resp.Header.Get("Range") != "0-99" {
		t.Fatalf("正常短尾块期望 202 / 0-99，实际 %d / %s", resp.StatusCode, resp.Header.Get("Range"))
	}
}

// 审查 6：chunk_bytes 小于上游 OCI-Chunk-Min-Length 时，非末块必须放大到最小值。
func TestChunkMinRaisesChunkSize(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 64 * KiB
	opts.maxRequestBytes = 256 * KiB
	env := newEnv(t, opts)
	env.upstream.ChunkMin = 128 * KiB
	env.upstream.EnforceChunkMin = true

	data := randomBytes(t, 300*KiB) // 128K + 128K + 44K
	dgst := digestOf(data)
	resp := env.do(http.MethodPost, "/v2/minchunk/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("严格上游期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	if got, ok := env.upstream.Blob("minchunk", dgst); !ok || !bytes.Equal(got, data) {
		t.Fatal("blob 不一致")
	}
	sizes := env.upstream.PatchBodySizes()
	if len(sizes) != 3 || sizes[0] != 128*KiB || sizes[1] != 128*KiB || sizes[2] != 44*KiB {
		t.Fatalf("分片应为 128K/128K/44K，实际 %v", sizes)
	}
}

// 审查 6：mount 回退创建的会话同样保留并遵守最小分片要求，且把要求转告客户端。
//
// 末块的语义按复审问题 3 修正：会话式 PATCH 的尾部不是 Blob 末块。300 KiB 的 PATCH 在
// 最小分片 128 KiB 下只发出 128K + 128K，剩下的 44K 由代理暂存（对客户端表现为已接收），
// 到最终 PUT 才作为整个 Blob 的末块发出。这样每个非末块 PATCH 都满足上游的最小分片要求。
func TestMountFallbackKeepsChunkMin(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 64 * KiB
	opts.maxRequestBytes = 256 * KiB
	env := newEnv(t, opts)
	env.upstream.ChunkMin = 128 * KiB
	env.upstream.EnforceChunkMin = true

	missing := digestOf([]byte("absent"))
	resp := env.do(http.MethodPost, "/v2/boundary/blobs/uploads/?mount="+missing+"&from=source", nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("mount 回退期望 202，实际 %d", resp.StatusCode)
	}
	if got := resp.Header.Get("OCI-Chunk-Min-Length"); got != strconv.Itoa(128*KiB) {
		t.Fatalf("回退会话应转告 OCI-Chunk-Min-Length，实际 %q", got)
	}
	loc := resp.Header.Get("Location")

	data := randomBytes(t, 300*KiB)
	dgst := digestOf(data)
	resp = env.do(http.MethodPatch, loc, data, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH 期望 202，实际 %d", resp.StatusCode)
	}
	if got := resp.Header.Get("OCI-Chunk-Min-Length"); got != strconv.Itoa(128*KiB) {
		t.Fatalf("PATCH 响应应转告 OCI-Chunk-Min-Length，实际 %q", got)
	}
	// 客户端可见进度包含暂存尾部：300 KiB 全部视为已接收。
	if got := resp.Header.Get("Range"); got != "0-"+strconv.Itoa(300*KiB-1) {
		t.Fatalf("PATCH 响应的 Range 应包含暂存尾部，实际 %s", got)
	}
	// PATCH 阶段只发出两个满足最小值的分片；44K 尾部暂存，不在此时发送。
	sizes := env.upstream.PatchBodySizes()
	if len(sizes) != 2 || sizes[0] != 128*KiB || sizes[1] != 128*KiB {
		t.Fatalf("PATCH 阶段应为 128K/128K，实际 %v", sizes)
	}

	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT 期望 201，实际 %d", resp.StatusCode)
	}
	// 暂存的 44K 在 PUT 阶段作为整个 Blob 的末块发出，长度可小于最小值。
	sizes = env.upstream.PatchBodySizes()
	if len(sizes) != 3 || sizes[2] != 44*KiB {
		t.Fatalf("PUT 阶段应补发 44K 末块，实际 %v", sizes)
	}
	for i, n := range sizes {
		if i < len(sizes)-1 && n < 128*KiB {
			t.Fatalf("非末块 %d 为 %d 字节，小于上游最小值", i, n)
		}
	}
	if got, ok := env.upstream.Blob("boundary", dgst); !ok || !bytes.Equal(got, data) {
		t.Fatal("blob 不一致")
	}
}

// 审查 6：部分写入后的剩余后缀若不是末块，必须满足最小分片要求，否则明确失败。
func TestChunkMinRecoverySuffixNonFinalFails(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 64 * KiB
	opts.maxRequestBytes = 192 * KiB
	env := newEnv(t, opts)
	env.upstream.ChunkMin = 48 * KiB
	env.upstream.EnforceChunkMin = true

	env.upstream.InjectPatchFault(registrytest.Fault{})                       // 首块正常
	env.upstream.InjectPatchFault(registrytest.Fault{AcceptPrefix: 20 * KiB}) // 第二块只接受前缀

	data := randomBytes(t, 3*64*KiB)
	dgst := digestOf(data)
	resp := env.do(http.MethodPost, "/v2/minchunk/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode == http.StatusCreated {
		t.Fatalf("非末块恢复后缀小于最小值时必须失败，实际 201: %s", body)
	}
	if !bytes.Contains(body, []byte("CHUNK_CONSTRAINT")) {
		t.Fatalf("应明确报告分片约束失败: %s", body)
	}
	if _, ok := env.upstream.Blob("minchunk", dgst); ok {
		t.Fatal("失败的上传不得产生 blob")
	}
}

// 审查 6：真实末块不受最小分片限制，包括部分写入后的恢复后缀。
func TestChunkMinRecoveryFinalChunkAllowed(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 64 * KiB
	opts.maxRequestBytes = 128 * KiB
	env := newEnv(t, opts)
	env.upstream.ChunkMin = 48 * KiB
	env.upstream.EnforceChunkMin = true

	env.upstream.InjectPatchFault(registrytest.Fault{})                      // 首块正常
	env.upstream.InjectPatchFault(registrytest.Fault{AcceptPrefix: 4 * KiB}) // 末块只接受前缀

	data := randomBytes(t, 64*KiB+10000) // 末块 10000 字节，小于最小值
	dgst := digestOf(data)
	resp := env.do(http.MethodPost, "/v2/minchunk/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("末块恢复后缀应被允许，实际 %d: %s", resp.StatusCode, body)
	}
	if got, ok := env.upstream.Blob("minchunk", dgst); !ok || !bytes.Equal(got, data) {
		t.Fatal("blob 不一致")
	}
}

// 审查 6：上游在 PATCH 响应中才公布最小分片长度时，后续分片必须立即按新约束规划。
func TestChunkMinAnnouncedMidStream(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 64 * KiB
	opts.maxRequestBytes = 256 * KiB
	env := newEnv(t, opts)
	env.upstream.ChunkMin = 128 * KiB
	env.upstream.AnnounceChunkMinOnPatchOnly = true
	env.upstream.EnforceChunkMin = true

	data := randomBytes(t, 300*KiB)
	dgst := digestOf(data)
	resp := env.do(http.MethodPost, "/v2/minchunk/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("中途公布最小值期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	sizes := env.upstream.PatchBodySizes()
	// 首块按配置值发送时上游尚未公布要求；之后必须放大到 128K。
	if len(sizes) != 3 || sizes[0] != 64*KiB || sizes[1] != 128*KiB || sizes[2] != 108*KiB {
		t.Fatalf("分片应为 64K/128K/108K，实际 %v", sizes)
	}
	if got, ok := env.upstream.Blob("minchunk", dgst); !ok || !bytes.Equal(got, data) {
		t.Fatal("blob 不一致")
	}
}
