package integration

import (
	"bytes"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/liushidai/ocichunk/internal/registrytest"
)

// 本文件覆盖流式分片与恢复：
//   - 问题 3：请求尾部 ≠ Blob 末块，不足最小分片的 PATCH 尾部必须暂存；
//   - 问题 4：已确认 1 字节的会话遇到 `Range: 0-0` 不能误判为进度回退；
//   - 问题 5：上游部分确认不消耗失败重试额度；
//   - 问题 9：最终 PUT 的重试与结果确认必须分开；
//   - 问题 7（流式侧）：已知声明长度时，字节不足必须在发送前拒绝。

// assertNonFinalPatchMin 校验除最后一次 PATCH 之外的每个分片都不小于 min。
func assertNonFinalPatchMin(t *testing.T, sizes []int64, min int64) {
	t.Helper()
	for i, n := range sizes {
		if i == len(sizes)-1 {
			continue
		}
		if n < min {
			t.Fatalf("非末次 PATCH %d 长度为 %d，小于上游最小分片 %d；全部分片: %v", i, n, min, sizes)
		}
	}
}

// createSession 创建会话并返回（本地化）Location。
func createSession(t *testing.T, env *testEnv, repo string) string {
	t.Helper()
	resp := env.do(http.MethodPost, "/v2/"+repo+"/blobs/uploads/", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("创建会话期望 202，实际 %d", resp.StatusCode)
	}
	return loc
}

// 问题 3 主路径：会话式 PATCH 的 64KiB 尾部必须暂存，只在最终 PUT 阶段作为末块发出。
func TestReview2SessionTailDeferredToPut(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 64 * KiB
	opts.maxRequestBytes = 256 * KiB
	env := newEnv(t, opts)
	env.upstream.ChunkMin = 128 * KiB
	env.upstream.EnforceChunkMin = true

	data := randomBytes(t, 192*KiB)
	dgst := digestOf(data)

	loc := createSession(t, env, "tail")
	resp := env.do(http.MethodPatch, loc, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH 期望 202，实际 %d: %s", resp.StatusCode, body)
	}
	// 客户端可见进度包含暂存的 64KiB。
	if got := resp.Header.Get("Range"); got != "0-196607" {
		t.Fatalf("PATCH 后 Range 期望 0-196607，实际 %q", got)
	}
	// 请求尾部不是 Blob 末块：64KiB 不得在 PATCH 阶段发出，只能暂存。
	if sizes := env.upstream.PatchBodySizes(); len(sizes) != 1 || sizes[0] != 131072 {
		t.Fatalf("PATCH 阶段只应发出 131072 字节（64KiB 尾部暂存），实际 %v", sizes)
	}

	resp = env.do(http.MethodGet, loc, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("状态查询期望 204，实际 %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Range"); got != "0-196607" {
		t.Fatalf("状态查询 Range 期望 0-196607（含暂存尾部），实际 %q", got)
	}

	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Logf("分片=%v 记录=%+v", env.upstream.PatchBodySizes(), env.upstream.Records())
		t.Fatalf("PUT 期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("tail", dgst)
	if !ok || !bytes.Equal(got, data) {
		t.Fatalf("blob 不一致：存在=%v 长度=%d 期望=%d", ok, len(got), len(data))
	}
	sizes := env.upstream.PatchBodySizes()
	if len(sizes) != 2 || sizes[0] != 131072 || sizes[1] != 65536 {
		t.Fatalf("上游分片应为 [131072 65536]（64KiB 只在 PUT 阶段作为末块发出），实际 %v", sizes)
	}
	assertNonFinalPatchMin(t, sizes, 128*KiB)

	// 整个过程中，凡在上游真实确认偏移 < 客户端可见进度时发送的分片都必须 ≥ 最小值；
	// 严格 mock 也会在这里以 416 拒绝任何提前发出的小片（上面的 PUT 会因此失败）。
	for _, rec := range env.upstream.Records() {
		if rec.Method == http.MethodPatch && rec.Status == http.StatusRequestedRangeNotSatisfiable {
			t.Fatalf("上游以严格最小分片拒绝了分片: %+v", rec)
		}
	}
}

// 问题 3：多次 PATCH 时，每次请求尾部都按最新约束规划，非末次分片始终 ≥ 最小值。
func TestReview2SessionTailAcrossMultiplePatches(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 64 * KiB
	opts.maxRequestBytes = 256 * KiB
	env := newEnv(t, opts)
	env.upstream.ChunkMin = 128 * KiB
	env.upstream.EnforceChunkMin = true

	first := randomBytes(t, 192*KiB)
	second := randomBytes(t, 200*KiB)
	data := append(append([]byte(nil), first...), second...)
	dgst := digestOf(data)

	loc := createSession(t, env, "tail")

	resp := env.do(http.MethodPatch, loc, first, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH1 期望 202，实际 %d", resp.StatusCode)
	}

	resp = env.do(http.MethodPatch, loc, second, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH2 期望 202，实际 %d: %s", resp.StatusCode, body)
	}
	wantRange := "0-" + strconv.Itoa(196608+204800-1)
	if got := resp.Header.Get("Range"); got != wantRange {
		t.Fatalf("PATCH2 后 Range 期望 %s（含暂存尾部），实际 %q", wantRange, got)
	}

	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT 期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("tail", dgst)
	if !ok || !bytes.Equal(got, data) {
		t.Fatalf("blob 不一致：存在=%v 长度=%d 期望=%d", ok, len(got), len(data))
	}
	assertNonFinalPatchMin(t, env.upstream.PatchBodySizes(), 128*KiB)
}

// 问题 3：客户端按公布进度（包含暂存尾部）声明 Content-Range，必须被接受。
func TestReview2ClientRangeUsesAnnouncedProgress(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 64 * KiB
	opts.maxRequestBytes = 256 * KiB
	env := newEnv(t, opts)
	env.upstream.ChunkMin = 128 * KiB
	env.upstream.EnforceChunkMin = true

	first := randomBytes(t, 192*KiB)
	second := randomBytes(t, 10*KiB)
	data := append(append([]byte(nil), first...), second...)
	dgst := digestOf(data)

	loc := createSession(t, env, "tail")
	resp := env.do(http.MethodPatch, loc, first, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH1 期望 202，实际 %d", resp.StatusCode)
	}

	// 起点等于客户端可见进度（196608 = 192KiB），而不是上游真实确认偏移 131072。
	headers := map[string]string{
		"Content-Range": "196608-" + strconv.Itoa(196608+len(second)-1),
	}
	resp = env.do(http.MethodPatch, loc, second, headers)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("按公布进度声明 Content-Range 的 PATCH 期望 202，实际 %d: %s", resp.StatusCode, body)
	}

	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT 期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("tail", dgst)
	if !ok || !bytes.Equal(got, data) {
		t.Fatal("blob 不一致")
	}
}

// 问题 3 + 问题 7：请求体截断时，已接收到暂存尾部不得丢失，残缺块不得转发。
func TestReview2PendingSurvivesTruncatedPatch(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 64 * KiB
	opts.maxRequestBytes = 256 * KiB
	env := newEnv(t, opts)
	env.upstream.ChunkMin = 128 * KiB
	env.upstream.EnforceChunkMin = true
	addr := env.proxy.Listener.Addr().String()

	data := randomBytes(t, 300*KiB)
	dgst := digestOf(data)

	loc := createSession(t, env, "tail")
	resp := env.do(http.MethodPatch, loc, data[:192*KiB], nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH1 期望 202，实际 %d", resp.StatusCode)
	}
	before := env.upstream.PatchCount()

	// 声明 10000 字节却只发 5000：60000 字节暂存尾部 + 残缺请求体必须整体保持可用。
	r, body := rawRequest(t, addr, http.MethodPatch, loc, uploadHeaders(10000),
		randomBytes(t, 5000), true)
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("截断的 PATCH 期望 400，实际 %d: %s", r.StatusCode, body)
	}
	if got := env.upstream.PatchCount(); got != before {
		t.Fatalf("截断的请求体不得转发任何分片：PATCH 数 %d -> %d", before, got)
	}

	resp = env.do(http.MethodGet, loc, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("状态查询期望 204，实际 %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Range"); got != "0-196607" {
		t.Fatalf("暂存尾部必须完好，Range 期望 0-196607，实际 %q", got)
	}

	// 正常续传剩余数据 + PUT 完成。
	resp = env.do(http.MethodPatch, loc, data[192*KiB:], nil)
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("续传 PATCH 期望 202，实际 %d: %s", resp.StatusCode, body)
	}
	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT 期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("tail", dgst)
	if !ok || !bytes.Equal(got, data) {
		t.Fatalf("blob 不一致：存在=%v 长度=%d 期望=%d", ok, len(got), len(data))
	}
	assertNonFinalPatchMin(t, env.upstream.PatchBodySizes(), 128*KiB)
}

// 问题 4：会话已确认恰好 1 字节时，状态查询的 `Range: 0-0` 与本地记录吻合，
// 不得判定为进度回退（修复前 502 且会话被移除）。
func TestReview2OneByteSessionNotRegression(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 5000)
	dgst := digestOf(data)

	loc := createSession(t, env, "onebyte")
	env.upstream.InjectPatchFault(registrytest.Fault{}) // 1 字节分片正常写入

	resp := env.do(http.MethodPatch, loc, data[:1], nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("1 字节 PATCH 期望 202，实际 %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Range"); got != "0-0" {
		t.Fatalf("1 字节后 Range 期望 0-0，实际 %q", got)
	}
	id := loc[strings.LastIndex(loc, "/")+1:]

	// 后续 PATCH 遇到暂态 500，重试前状态查询得到 0-0。
	env.upstream.InjectPatchFault(registrytest.Fault{Status: http.StatusInternalServerError})
	resp = env.do(http.MethodPatch, loc, data[1:], nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("已确认 1 字节的会话继续 PATCH 期望 202，实际 %d: %s", resp.StatusCode, body)
	}
	if _, ok := env.server.Sessions().Lookup(id); !ok {
		t.Fatal("会话不得被移除")
	}

	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT 期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("onebyte", dgst)
	if !ok || !bytes.Equal(got, data) {
		t.Fatalf("blob 不一致：存在=%v 长度=%d 期望=%d", ok, len(got), len(data))
	}
}

// 问题 5：max_retries=1 时连续两次上游部分确认（202 短 Range）不得耗尽重试额度。
func TestReview2PartialWritesDoNotConsumeRetries(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 128 * KiB
	opts.maxRequestBytes = 256 * KiB
	opts.maxRetries = 1
	env := newEnv(t, opts)

	data := randomBytes(t, 3*128*KiB)
	dgst := digestOf(data)

	// 前两次 PATCH 都只接受 32KiB 前缀：第一个分片需要两次续发。
	env.upstream.InjectPatchFault(registrytest.Fault{AcceptPrefix: 32 * KiB})
	env.upstream.InjectPatchFault(registrytest.Fault{AcceptPrefix: 32 * KiB})

	resp := env.do(http.MethodPost, "/v2/partial/blobs/uploads/?digest="+dgst, data, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("部分写入不应消耗重试额度，期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("partial", dgst)
	if !ok || !bytes.Equal(got, data) {
		t.Fatalf("blob 不一致：存在=%v 长度=%d 期望=%d", ok, len(got), len(data))
	}
	sizes := env.upstream.PatchBodySizes()
	if len(sizes) < 4 || sizes[0] != 128*KiB || sizes[1] != 96*KiB || sizes[2] != 64*KiB {
		t.Fatalf("应出现两次短块后补发，实际分片 %v", sizes)
	}
}

// 问题 9(a)：状态查询失败（503）时不得重发最终 PUT。
func TestReview2FinalPutNoBlindRetryOnStatusFailure(t *testing.T) {
	opts := defaultOptions()
	opts.maxRetries = 1
	env := newEnv(t, opts)

	data := randomBytes(t, 4096)
	dgst := digestOf(data)
	loc := createSession(t, env, "final")
	resp := env.do(http.MethodPatch, loc, data, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH 期望 202，实际 %d", resp.StatusCode)
	}

	env.upstream.InjectPutFault(registrytest.Fault{Status: http.StatusRequestedRangeNotSatisfiable})
	env.upstream.InjectPutFault(registrytest.Fault{Status: http.StatusRequestedRangeNotSatisfiable})
	env.upstream.InjectStatusFault(registrytest.Fault{Status: http.StatusServiceUnavailable})

	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	body := readBody(t, resp)
	if got := env.upstream.FinalPuts; got != 1 {
		t.Fatalf("状态未知时不得重发最终 PUT：应恰好发送 1 次（修复前为 2 次），实际 %d", got)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		t.Fatalf("状态未知时不得重发 PUT，实际 %d: %s", resp.StatusCode, body)
	}
	if _, ok := env.upstream.Blob("final", dgst); ok {
		t.Fatal("失败的请求不得产生 blob")
	}
}

// 问题 9(a')：状态查询正常时，416 后允许重发 PUT 并成功（护栏）。
func TestReview2FinalPutRetriesAfter416(t *testing.T) {
	opts := defaultOptions()
	opts.maxRetries = 1
	env := newEnv(t, opts)

	data := randomBytes(t, 4096)
	dgst := digestOf(data)
	loc := createSession(t, env, "final")
	resp := env.do(http.MethodPatch, loc, data, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH 期望 202，实际 %d", resp.StatusCode)
	}

	env.upstream.InjectPutFault(registrytest.Fault{Status: http.StatusRequestedRangeNotSatisfiable})

	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("状态支持重发时 PUT 期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("final", dgst)
	if !ok || !bytes.Equal(got, data) {
		t.Fatal("blob 不一致")
	}
}

// 问题 9(b)：首次 PUT 503，重试的 PUT 已提交但响应丢失，必须 HEAD 确认成功。
func TestReview2FinalPutCommitResponseLostRetries(t *testing.T) {
	opts := defaultOptions()
	opts.maxRetries = 1
	env := newEnv(t, opts)

	data := randomBytes(t, 4096)
	dgst := digestOf(data)
	loc := createSession(t, env, "final")
	resp := env.do(http.MethodPatch, loc, data, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH 期望 202，实际 %d", resp.StatusCode)
	}

	env.upstream.InjectPutFault(registrytest.Fault{Status: http.StatusServiceUnavailable})
	env.upstream.InjectPutFault(registrytest.Fault{CommitBeforeDrop: true})

	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("提交已落盘时应 HEAD 确认并返回 201，实际 %d: %s", resp.StatusCode, body)
	}
	got, ok := env.upstream.Blob("final", dgst)
	if !ok || !bytes.Equal(got, data) {
		t.Fatal("blob 不一致")
	}
}

// 问题 9.2：重试耗尽后仍允许一次只读 HEAD 确认（max_retries=0 时同样进行）。
func TestReview2FinalPutReadOnlyConfirmAfterExhaustion(t *testing.T) {
	opts := defaultOptions()
	opts.maxRetries = 0
	env := newEnv(t, opts)

	data := randomBytes(t, 4096)
	dgst := digestOf(data)
	loc := createSession(t, env, "final")
	resp := env.do(http.MethodPatch, loc, data, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH 期望 202，实际 %d", resp.StatusCode)
	}

	env.upstream.InjectPutFault(registrytest.Fault{CommitBeforeDrop: true})

	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("耗尽后只读确认应返回 201，实际 %d: %s", resp.StatusCode, body)
	}
	if _, ok := env.upstream.Blob("final", dgst); !ok {
		t.Fatal("上游缺少 blob")
	}
}

// 问题 9.2：max_retries=0 且 PUT 明确 503 时，不得重发，必须失败。
func TestReview2FinalPutNoRetryWhenDisabled(t *testing.T) {
	opts := defaultOptions()
	opts.maxRetries = 0
	env := newEnv(t, opts)

	data := randomBytes(t, 4096)
	dgst := digestOf(data)
	loc := createSession(t, env, "final")
	resp := env.do(http.MethodPatch, loc, data, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH 期望 202，实际 %d", resp.StatusCode)
	}

	env.upstream.InjectPutFault(registrytest.Fault{Status: http.StatusServiceUnavailable})

	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		t.Fatalf("上游 503 时不得返回成功，实际 %d: %s", resp.StatusCode, body)
	}
	if got := env.upstream.FinalPuts; got != 1 {
		t.Fatalf("max_retries=0 时 PUT 应只发 1 次，实际 %d", got)
	}
}

// 问题 3：mount 回退会话的 PATCH 尾部同样按「请求尾部 ≠ Blob 末块」处理——
// 不足最小分片的 44KiB 暂存到最终 PUT，上传整体仍然成功。
// 既有用例 TestMountFallbackKeepsChunkMin 已按同一语义更新（断言 PATCH 阶段只发 128K/128K）。
func TestReview2MountFallbackTailDeferred(t *testing.T) {
	opts := defaultOptions()
	opts.chunkBytes = 64 * KiB
	opts.maxRequestBytes = 256 * KiB
	env := newEnv(t, opts)
	env.upstream.ChunkMin = 128 * KiB
	env.upstream.EnforceChunkMin = true

	missing := digestOf([]byte("absent"))
	resp := env.do(http.MethodPost, "/v2/boundary/blobs/uploads/?mount="+missing+"&from=source", nil, nil)
	loc := resp.Header.Get("Location")
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("mount 回退期望 202，实际 %d", resp.StatusCode)
	}

	data := randomBytes(t, 300*KiB)
	dgst := digestOf(data)
	resp = env.do(http.MethodPatch, loc, data, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH 期望 202，实际 %d", resp.StatusCode)
	}
	// PATCH 阶段只发出两个 128KiB 分片，44KiB 尾部暂存。
	if sizes := env.upstream.PatchBodySizes(); len(sizes) != 2 || sizes[0] != 128*KiB || sizes[1] != 128*KiB {
		t.Fatalf("PATCH 阶段应为 [131072 131072]（44KiB 尾部暂存），实际 %v", sizes)
	}

	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT 期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	if got, ok := env.upstream.Blob("boundary", dgst); !ok || !bytes.Equal(got, data) {
		t.Fatal("blob 不一致")
	}
	sizes := env.upstream.PatchBodySizes()
	if len(sizes) != 3 || sizes[2] != 44*KiB {
		t.Fatalf("最终应为 128K/128K/44K，实际 %v", sizes)
	}
}

// 问题 7（流式侧）：已知声明长度时，干净 EOF 但字节不足必须在发送前拒绝。
func TestReview2KnownLengthTailRejectedBeforeSend(t *testing.T) {
	opts := defaultOptions()
	env := newEnv(t, opts)

	loc := createSession(t, env, "short")
	// 未知长度（chunked）发送，只带 Content-Range: 0-9，实际仅 3 字节。
	req, err := http.NewRequest(http.MethodPatch, env.proxy.URL+loc,
		chunkedReader{bytes.NewReader([]byte{1, 2, 3})})
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Range", "0-9")
	resp, err := env.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("字节不足的请求期望 400，实际 %d: %s", resp.StatusCode, body)
	}
	if got := env.upstream.PatchCount(); got != 0 {
		t.Fatalf("残缺尾块不得在发送前被转发，上游 PATCH 数应为 0，实际 %d", got)
	}

	resp = env.do(http.MethodGet, loc, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("会话必须保留，状态查询期望 204，实际 %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Range"); got != "0-0" {
		t.Fatalf("Range 期望 0-0，实际 %q", got)
	}
}

// 修复过程中的新发现：消歧路径上的第二次状态查询遇到可重试的暂态错误（如 503）时，
// 不得把会话置为 FAILED。主路径对同类错误是「可重试则继续重试」，这里必须一致；
// 否则当前 PATCH 仍返回 202，而会话已被标记为终止态并在请求结束时被移除，客户端下一步得到 404。
func TestReview2DisambiguationSurvivesTransientStatusError(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 3000)
	dgst := digestOf(data)
	loc := createSession(t, env, "disambig")
	id := loc[strings.LastIndex(loc, "/")+1:]

	// 首块恰好 1 字节且「已写入但响应丢失」：重试前的状态查询返回 0-0（歧义），
	// 探针因 offset 0 已有数据而 416，随后还需要第二次状态查询才能确定偏移。
	env.upstream.InjectPatchFault(registrytest.Fault{DropResponse: true, ConsumeBody: true})
	// 第一次状态查询正常返回 0-0；第二次（消歧内部）遇到暂态 503；之后恢复正常。
	env.upstream.InjectStatusFault(registrytest.Fault{})
	env.upstream.InjectStatusFault(registrytest.Fault{Status: http.StatusServiceUnavailable})

	resp := env.do(http.MethodPatch, loc, data[:1], nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("暂态状态查询错误不应使 PATCH 失败，期望 202，实际 %d: %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Range"); got != "0-0" {
		t.Fatalf("1 字节已确认，Range 期望 0-0，实际 %q", got)
	}
	if _, ok := env.server.Sessions().Lookup(id); !ok {
		t.Fatal("可重试的状态查询错误不得使会话进入终止态而被移除")
	}

	// 会话必须仍然可用：续传并完成。
	resp = env.do(http.MethodPatch, loc, data[1:], nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("续传 PATCH 期望 202，实际 %d", resp.StatusCode)
	}
	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT 期望 201，实际 %d: %s", resp.StatusCode, body)
	}
	if got, ok := env.upstream.Blob("disambig", dgst); !ok || !bytes.Equal(got, data) {
		t.Fatalf("blob 不一致：存在=%v 长度=%d 期望=%d", ok, len(got), len(data))
	}
}
