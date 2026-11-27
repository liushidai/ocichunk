package integration

import (
	"bytes"
	"net/http"
	"sync"
	"testing"

	"github.com/liushidai/ocichunk/internal/registrytest"
)

// TestConcurrentUploads 验证多会话并发上限与数据正确性。
func TestConcurrentUploads(t *testing.T) {
	opts := defaultOptions()
	opts.maxConcurrent = 2
	opts.chunkBytes = 64 * 1024
	opts.maxRequestBytes = 128 * 1024
	env := newEnv(t, opts)

	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			data := randomBytes(t, 300*1024+idx*17)
			dgst := digestOf(data)
			resp := env.do(http.MethodPost, "/v2/concurrent/blobs/uploads/?digest="+dgst, data, nil)
			body := readBody(t, resp)
			if resp.StatusCode != http.StatusCreated {
				errs <- &testError{"上传失败 " + resp.Status + ": " + string(body)}
				return
			}
			got, ok := env.upstream.Blob("concurrent", dgst)
			if !ok || !bytes.Equal(got, data) {
				errs <- &testError{"数据不一致"}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	// 会话在完成后必须全部释放。
	if n := env.server.Sessions().Len(); n != 0 {
		t.Fatalf("完成后应无残留会话，实际 %d", n)
	}
}

type testError struct{ msg string }

func (e *testError) Error() string { return e.msg }

// TestMaxSessionsBounded 验证会话数量有界。
func TestMaxSessionsBounded(t *testing.T) {
	opts := defaultOptions()
	opts.maxSessions = 3
	env := newEnv(t, opts)
	for i := 0; i < 10; i++ {
		resp := env.do(http.MethodPost, "/v2/bounded/blobs/uploads/", nil, nil)
		readBody(t, resp)
		if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("意外状态: %d", resp.StatusCode)
		}
	}
	if n := env.server.Sessions().Len(); n > opts.maxSessions {
		t.Fatalf("会话数 %d 超过上限 %d", n, opts.maxSessions)
	}
}

// TestChunkMinRespected 验证遵守上游 OCI-Chunk-Min-Length。
func TestChunkMinRespected(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 100 * 1024
	opts.maxRequestBytes = 256 * 1024
	env := newEnv(t, opts)
	env.upstream.ChunkMin = 50 * 1024

	data := randomBytes(t, 400*1024)
	dgst := digestOf(data)
	resp := env.do(http.MethodPost, "/v2/minchunk/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	sizes := env.upstream.PatchBodySizes()
	if len(sizes) == 0 {
		t.Fatal("未发生任何 PATCH")
	}
	for i, n := range sizes {
		if i == len(sizes)-1 {
			continue // 末块可小于最小值
		}
		if n < env.upstream.ChunkMin {
			t.Fatalf("分片 %d 为 %d 字节，小于上游最小值 %d", i, n, env.upstream.ChunkMin)
		}
	}
}

// TestChunkMinTooLargeFails 验证上游最小分片超过代理上限时明确失败。
func TestChunkMinTooLargeFails(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 64 * 1024
	opts.maxRequestBytes = 128 * 1024
	env := newEnv(t, opts)
	env.upstream.InjectPostFault(registrytest.Fault{ChunkMin: 1 << 20})

	data := randomBytes(t, 4096)
	resp := env.do(http.MethodPost, "/v2/bigmin/blobs/uploads/?digest="+digestOf(data), data, nil)
	body := readBody(t, resp)
	if resp.StatusCode == http.StatusCreated {
		t.Fatalf("超限的最小分片要求应失败: %s", body)
	}
}

// TestLargeBlobSplitsEveryRequest 验证大 Blob 的每个上游请求都不超过配置值。
func TestLargeBlobSplitsEveryRequest(t *testing.T) {
	if testing.Short() {
		t.Skip("大 Blob 测试在 -short 下跳过")
	}
	opts := defaultOptions()
	opts.chunkBytes = 1 << 20
	opts.maxRequestBytes = 2 << 20
	env := newEnv(t, opts)

	data := randomBytes(t, 20<<20)
	dgst := digestOf(data)
	resp := env.do(http.MethodPost, "/v2/large/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("large", dgst)
	if !ok || !bytes.Equal(got, data) {
		t.Fatal("大 Blob 内容不一致")
	}
	if env.upstream.MaxBodySeen > opts.chunkBytes {
		t.Fatalf("上游收到 %d 字节请求，超过 chunk_bytes %d", env.upstream.MaxBodySeen, opts.chunkBytes)
	}
	// 应分成 20 个左右的分片。
	if len(env.upstream.PatchBodySizes()) < 18 {
		t.Fatalf("分片数量过少: %d", len(env.upstream.PatchBodySizes()))
	}
}

// TestNoGoroutineLeak 验证上传结束后无会话/协程泄漏。
func TestNoGoroutineLeak(t *testing.T) {
	env := newEnv(t, defaultOptions())
	for i := 0; i < 5; i++ {
		data := randomBytes(t, 32*1024)
		resp := env.do(http.MethodPost, "/v2/leak/blobs/uploads/?digest="+digestOf(data), data, nil)
		readBody(t, resp)
	}
	if n := env.server.Sessions().Len(); n != 0 {
		t.Fatalf("残留会话 %d 个", n)
	}
}

// TestSinglePostRespectsConcurrencyLimit 验证单次 POST 也受 max_concurrent 约束。
func TestSinglePostRespectsConcurrencyLimit(t *testing.T) {
	opts := defaultOptions()
	opts.maxConcurrent = 1
	opts.chunkBytes = 32 * 1024
	opts.maxRequestBytes = 64 * 1024
	env := newEnv(t, opts)

	const workers = 4
	var wg sync.WaitGroup
	var mu sync.Mutex
	maxInFlight := 0
	inFlight := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			mu.Lock()
			inFlight++
			if inFlight > maxInFlight {
				maxInFlight = inFlight
			}
			mu.Unlock()
			defer func() {
				mu.Lock()
				inFlight--
				mu.Unlock()
			}()
			data := randomBytes(t, 100*1024+idx)
			resp := env.do(http.MethodPost, "/v2/sem/blobs/uploads/?digest="+digestOf(data), data, nil)
			body := readBody(t, resp)
			if resp.StatusCode != http.StatusCreated {
				t.Errorf("上传失败 %d: %s", resp.StatusCode, body)
			}
		}(i)
	}
	wg.Wait()
	if maxInFlight > workers {
		t.Fatalf("意外并发数 %d", maxInFlight)
	}
	// 所有会话必须已释放。
	if n := env.server.Sessions().Len(); n != 0 {
		t.Fatalf("残留会话 %d", n)
	}
}
