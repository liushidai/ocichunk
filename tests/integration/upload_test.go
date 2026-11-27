package integration

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// TestBaseEndpoint 验证 /v2/ 转发并保留 challenge。
func TestBaseEndpoint(t *testing.T) {
	env := newEnv(t, defaultOptions())
	resp := env.do(http.MethodGet, "/v2/", nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("期望 200，实际 %d: %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Docker-Distribution-API-Version"); got != "registry/2.0" {
		t.Fatalf("缺少 API 版本头: %q", got)
	}
}

// TestSinglePostUpload 验证带 digest+body 的 POST 被转换为分片流程。
func TestSinglePostUpload(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 2*1024*1024+12345)
	dgst := digestOf(data)

	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+dgst, data,
		map[string]string{"Content-Type": "application/octet-stream"})
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("backend", dgst)
	if !ok {
		t.Fatal("上游未收到 blob")
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("上游 blob 内容不一致：长度 %d vs %d", len(got), len(data))
	}
	// 每个 PATCH 都必须 <= chunk_bytes
	for _, n := range env.upstream.PatchBodySizes() {
		if n > env.cfg.Upload.ChunkBytes {
			t.Fatalf("PATCH body %d 超过 chunk_bytes %d", n, env.cfg.Upload.ChunkBytes)
		}
	}
	if resp.Header.Get("Location") == "" {
		t.Fatal("缺少 Location")
	}
}

// TestChunkedSessionUpload 验证 POST/PATCH/PUT 会话式上传。
func TestChunkedSessionUpload(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 3*1024*1024+7)
	dgst := digestOf(data)

	// 1) 创建会话
	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/", nil, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("创建会话期望 202，实际 %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "/v2/backend/blobs/uploads/") {
		t.Fatalf("Location 未本地化: %q", loc)
	}
	if resp.Header.Get("Range") != "0-0" {
		t.Fatalf("初始 Range 期望 0-0，实际 %q", resp.Header.Get("Range"))
	}
	readBody(t, resp)

	// 2) 分两次 PATCH
	half := len(data) / 2
	resp = env.do(http.MethodPatch, loc, data[:half], map[string]string{"Content-Type": "application/octet-stream"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH1 期望 202，实际 %d", resp.StatusCode)
	}
	loc = resp.Header.Get("Location")
	if got := resp.Header.Get("Range"); got != fmt.Sprintf("0-%d", half-1) {
		t.Fatalf("PATCH1 Range 错误: %q", got)
	}
	readBody(t, resp)

	resp = env.do(http.MethodPatch, loc, data[half:], map[string]string{"Content-Type": "application/octet-stream"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH2 期望 202，实际 %d", resp.StatusCode)
	}
	loc = resp.Header.Get("Location")
	readBody(t, resp)

	// 3) 空 PUT 完成
	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT 期望 201，实际 %d: %s", resp.StatusCode, readBody(t, resp))
	}
	got, ok := env.upstream.Blob("backend", dgst)
	if !ok || !bytes.Equal(got, data) {
		t.Fatal("上游 blob 缺失或内容不一致")
	}
}

// TestZeroAndOneByteUploads 覆盖 0 字节与 1 字节边界。
func TestZeroAndOneByteUploads(t *testing.T) {
	cases := [][]byte{{}, {'x'}}
	for _, data := range cases {
		t.Run(fmt.Sprintf("size=%d", len(data)), func(t *testing.T) {
			env := newEnv(t, defaultOptions())
			dgst := digestOf(data)
			resp := env.do(http.MethodPost, "/v2/edge/blobs/uploads/?digest="+dgst, data, nil)
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, readBody(t, resp))
			}
			readBody(t, resp)
			got, ok := env.upstream.Blob("edge", dgst)
			if !ok {
				t.Fatal("上游缺少 blob")
			}
			if len(got) != len(data) {
				t.Fatalf("长度不符：%d vs %d", len(got), len(data))
			}
		})
	}
}

// TestChunkBoundaryUpload 验证恰好等于 chunk 边界与尾块。
func TestChunkBoundaryUpload(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 1024
	opts.maxRequestBytes = 4096
	for _, size := range []int{1024, 1025, 2048, 3072} {
		t.Run(fmt.Sprintf("size=%d", size), func(t *testing.T) {
			env := newEnv(t, opts)
			data := randomBytes(t, size)
			dgst := digestOf(data)
			resp := env.do(http.MethodPost, "/v2/boundary/blobs/uploads/?digest="+dgst, data, nil)
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, readBody(t, resp))
			}
			readBody(t, resp)
			got, ok := env.upstream.Blob("boundary", dgst)
			if !ok || !bytes.Equal(got, data) {
				t.Fatal("上游 blob 不一致")
			}
			for _, n := range env.upstream.PatchBodySizes() {
				if n > opts.chunkBytes {
					t.Fatalf("PATCH body %d 超过 %d", n, opts.chunkBytes)
				}
			}
		})
	}
}

// TestBlobMount 验证 mount 成功返回 201。
func TestBlobMount(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 4096)
	dgst := env.upstream.AddBlob("source", data)

	resp := env.do(http.MethodPost,
		"/v2/boundary/blobs/uploads/?mount="+dgst+"&from=source", nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("mount 期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Docker-Content-Digest"); got != dgst {
		t.Fatalf("digest 头错误: %q", got)
	}
}

// TestMountFallback 验证 mount 未命中回退为 202 会话。
func TestMountFallback(t *testing.T) {
	env := newEnv(t, defaultOptions())
	missing := digestOf([]byte("not-there"))
	resp := env.do(http.MethodPost,
		"/v2/boundary/blobs/uploads/?mount="+missing+"&from=source", nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("mount 回退期望 202，实际 %d", resp.StatusCode)
	}
}

// TestHeadDedup 验证已存在 blob 的 HEAD 去重。
func TestHeadDedup(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 1024)
	dgst := env.upstream.AddBlob("backend", data)

	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/?digest="+dgst, data, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d", resp.StatusCode)
	}
	if env.upstream.PatchCount() != 0 {
		t.Fatalf("已存在 blob 不应再上传，实际发生 %d 次 PATCH", env.upstream.PatchCount())
	}
}

// TestManifestForwarding 验证 manifest PUT/GET 透明转发且内容不变。
func TestManifestForwarding(t *testing.T) {
	env := newEnv(t, defaultOptions())
	manifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + strings.Repeat("a", 64) + `","size":2},"layers":[]}`)

	resp := env.do(http.MethodPut, "/v2/backend/manifests/latest", manifest,
		map[string]string{"Content-Type": "application/vnd.oci.image.manifest.v1+json"})
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT manifest 期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	dgst := resp.Header.Get("Docker-Content-Digest")
	if dgst == "" {
		t.Fatal("缺少 Docker-Content-Digest")
	}

	resp = env.do(http.MethodGet, "/v2/backend/manifests/latest", nil, nil)
	got := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET manifest 期望 200，实际 %d", resp.StatusCode)
	}
	if !bytes.Equal(got, manifest) {
		t.Fatal("manifest 内容被修改")
	}
	ct := resp.Header.Get("Content-Type")
	if ct != "application/vnd.oci.image.manifest.v1+json" {
		t.Fatalf("Content-Type 被修改: %q", ct)
	}
}

// TestTagsAndReferrers 验证 tags/list 与 referrers 转发。
func TestTagsAndReferrers(t *testing.T) {
	env := newEnv(t, defaultOptions())
	env.upstream.AddManifest("backend", "v1", []byte(`{"schemaVersion":2}`), "application/vnd.oci.image.manifest.v1+json")

	resp := env.do(http.MethodGet, "/v2/backend/tags/list", nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tags 期望 200，实际 %d", resp.StatusCode)
	}
	if !bytes.Contains(body, []byte(`"v1"`)) {
		t.Fatalf("tags 内容错误: %s", body)
	}
	ct := resp.Header.Get("Content-Type")
	if ct != "application/json" {
		t.Fatalf("tags Content-Type 错误: %q", ct)
	}

	resp = env.do(http.MethodGet, "/v2/backend/referrers/"+digestOf([]byte("x")), nil, nil)
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("referrers 期望 200，实际 %d", resp.StatusCode)
	}
	if !bytes.Contains(body, []byte("image.index")) {
		t.Fatalf("referrers 内容错误: %s", body)
	}
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// TestPatchSplitsIntoChunks 验证一次大的客户端 PATCH 会被拆成多个顺序上游分片，
// 且每片都不超过 chunk_bytes、Content-Range 连续。
func TestPatchSplitsIntoChunks(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 256 * 1024
	opts.maxRequestBytes = 512 * 1024
	env := newEnv(t, opts)

	data := randomBytes(t, 1024*1024+321) // 约 4 个分片
	dgst := digestOf(data)

	resp := env.do(http.MethodPost, "/v2/backend/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)

	resp = env.do(http.MethodPatch, loc, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("期望 202，实际 %d: %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Range"); got != "0-"+itoa(len(data)-1) {
		t.Fatalf("累计 Range 错误: %q", got)
	}

	sizes := env.upstream.PatchBodySizes()
	if len(sizes) < 4 {
		t.Fatalf("应拆成至少 4 个上游分片，实际 %d: %v", len(sizes), sizes)
	}
	var wantStart int64
	for i, n := range sizes {
		if n > opts.chunkBytes {
			t.Fatalf("分片 %d 为 %d 字节，超过 chunk_bytes %d", i, n, opts.chunkBytes)
		}
		if n != opts.chunkBytes && i != len(sizes)-1 {
			t.Fatalf("非末块 %d 长度异常: %d", i, n)
		}
		wantStart += n
	}
	if wantStart != int64(len(data)) {
		t.Fatalf("分片总和 %d != 数据长度 %d", wantStart, len(data))
	}

	// 每个上游 PATCH 的 Content-Range 必须连续且闭区间正确。
	var expectStart int64
	for _, rec := range env.upstream.Records() {
		if rec.Method != http.MethodPatch {
			continue
		}
		want := itoa(int(expectStart)) + "-" + itoa(int(expectStart+rec.Length-1))
		if rec.RangeHd != want {
			t.Fatalf("Content-Range=%q 期望 %q", rec.RangeHd, want)
		}
		expectStart += rec.Length
	}

	loc = resp.Header.Get("Location")
	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT 期望 201，实际 %d", resp.StatusCode)
	}
	got, ok := env.upstream.Blob("backend", dgst)
	if !ok || !bytes.Equal(got, data) {
		t.Fatal("上游 blob 内容不一致")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// TestMountWithoutFromFallsBack 验证 mount 缺少 from 时回退为普通会话而不是 400。
func TestMountWithoutFromFallsBack(t *testing.T) {
	env := newEnv(t, defaultOptions())
	missing := digestOf([]byte("absent"))
	resp := env.do(http.MethodPost, "/v2/boundary/blobs/uploads/?mount="+missing, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("缺少 from 时应回退为 202，实际 %d", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc == "" {
		t.Fatal("回退会话缺少 Location")
	}
}

// TestMountWithInvalidFromFallsBack 验证 from 非法时回退而不是拒绝整个请求。
func TestMountWithInvalidFromFallsBack(t *testing.T) {
	env := newEnv(t, defaultOptions())
	missing := digestOf([]byte("absent"))
	resp := env.do(http.MethodPost, "/v2/boundary/blobs/uploads/?mount="+missing+"&from=BAD/../x", nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("非法 from 时应回退为 202，实际 %d", resp.StatusCode)
	}
}
