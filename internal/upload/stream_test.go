package upload

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/liushidai/ocichunk/internal/auth"
	"github.com/liushidai/ocichunk/internal/config"
	"github.com/liushidai/ocichunk/internal/digest"
	"github.com/liushidai/ocichunk/internal/registry"
	"github.com/liushidai/ocichunk/internal/registrytest"
)

// 本文件是流式层（internal/upload/stream.go）的白盒回归测试，对应复审问题 3/4/5/9，
// 直接驱动 Run/Finalize 并观察会话内部暂存尾部与上游实际分片长度。

// newTestStreamer 构造指向 mock registry 的 Streamer（不经过 proxy）。
func newTestStreamer(t *testing.T, reg *registrytest.Registry) (*Streamer, *Manager) {
	t.Helper()
	u, err := url.Parse(reg.URL())
	if err != nil {
		t.Fatalf("解析 mock 上游 URL 失败: %v", err)
	}
	client, err := registry.NewClient(registry.Options{
		BaseURL:        u,
		RootCAs:        testCertPool(t, reg),
		RequestTimeout: 5 * time.Second,
		MaxBytes:       1 << 20,
	})
	if err != nil {
		t.Fatalf("创建 registry 客户端失败: %v", err)
	}
	up := NewUpstream(client, auth.NewUpstream(config.AuthConfig{Mode: config.AuthModePassthrough}), config.UploadConfig{
		MaxRequestBytes: 256 << 10,
		RequestTimeout:  5 * time.Second,
	})
	m := NewManager(8, time.Hour)
	t.Cleanup(m.Close)
	return NewStreamer(up, Config{
		ChunkBytes:     64 << 10,
		MaxRequest:     256 << 10,
		MaxRetries:     1,
		RetryBase:      time.Millisecond,
		RetryMax:       2 * time.Millisecond,
		RequestTimeout: 5 * time.Second,
	}, m), m
}

// testCertPool 返回信任 mock 自签证书的池。
func testCertPool(t *testing.T, reg *registrytest.Registry) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(reg.Server.Certificate())
	return pool
}

// 问题 3：会话式 PATCH 的请求尾部不是 Blob 末块，不足最小分片时必须暂存。
func TestStreamRunStashesRequestTail(t *testing.T) {
	reg := registrytest.New()
	defer reg.Close()
	reg.ChunkMin = 128 << 10
	reg.EnforceChunkMin = true

	streamer, _ := newTestStreamer(t, reg)
	sess := NewSession("s1", "repo", "subj")
	start := startUploadForTest(t, streamer, sess, "repo")

	data := make([]byte, 192<<10)
	for i := range data {
		data[i] = byte(i)
	}

	res, err := streamer.Run(context.Background(), sess, StreamOptions{
		Repo:          "repo",
		Location:      start,
		Body:          bytes.NewReader(data),
		ContentLength: int64(len(data)),
		Final:         false,
	})
	if err != nil {
		t.Fatalf("Run 期望成功，实际 %v", err)
	}
	if got := sess.ConfirmedOffset(); got != 128<<10 {
		t.Fatalf("上游确认偏移应为 131072，实际 %d", got)
	}
	if got := sess.ClientOffset(); got != int64(len(data)) {
		t.Fatalf("客户端可见进度应为 196608，实际 %d", got)
	}
	if got := sess.Snapshot().Pending; got != 64<<10 {
		t.Fatalf("暂存尾部应为 65536 字节，实际 %d", got)
	}
	if got := reg.PatchBodySizes(); len(got) != 1 || got[0] != 128<<10 {
		t.Fatalf("PATCH 阶段只应发出 131072 字节，实际 %v", got)
	}
	if res.Confirmed != 128<<10 {
		t.Fatalf("结果确认偏移应为 131072，实际 %d", res.Confirmed)
	}
}

// 问题 3：下一次 Final Run 必须先发送暂存尾部，且其尾部按 Blob 末块处理。
func TestStreamRunSendsPendingBeforeBody(t *testing.T) {
	reg := registrytest.New()
	defer reg.Close()
	reg.ChunkMin = 128 << 10
	reg.EnforceChunkMin = true

	streamer, _ := newTestStreamer(t, reg)
	sess := NewSession("s1", "repo", "subj")
	start := startUploadForTest(t, streamer, sess, "repo")

	all := make([]byte, 192<<10)
	for i := range all {
		all[i] = byte(i * 7)
	}
	if _, err := streamer.Run(context.Background(), sess, StreamOptions{
		Repo:          "repo",
		Location:      start,
		Body:          bytes.NewReader(all),
		ContentLength: int64(len(all)),
		Final:         false,
	}); err != nil {
		t.Fatalf("首个 Run 失败: %v", err)
	}
	if got := sess.Snapshot().Pending; got != 64<<10 {
		t.Fatalf("暂存尾部应为 65536 字节，实际 %d", got)
	}

	// 最终 PUT（空 body）：暂存尾部必须作为末块发出。
	if _, err := streamer.Run(context.Background(), sess, StreamOptions{
		Repo:          "repo",
		Location:      start,
		Body:          bytes.NewReader(nil),
		ContentLength: 0,
		Final:         true,
	}); err != nil {
		t.Fatalf("最终 Run 失败: %v", err)
	}
	if got := sess.Snapshot().Pending; got != 0 {
		t.Fatalf("最终 Run 之后不应残留暂存尾部，实际 %d", got)
	}
	if got := sess.ConfirmedOffset(); got != int64(len(all)) {
		t.Fatalf("最终确认偏移应为 %d，实际 %d", len(all), got)
	}
	sizes := reg.PatchBodySizes()
	if len(sizes) != 2 || sizes[0] != 128<<10 || sizes[1] != 64<<10 {
		t.Fatalf("上游分片应为 [131072 65536]（首块按最小值，第二块来自暂存尾部），实际 %v", sizes)
	}
	if err := streamer.Finalize(context.Background(), sess, "repo", "", mustDigest(t, all)); err != nil {
		t.Fatalf("Finalize 失败: %v", err)
	}
	got, ok := reg.Blob("repo", HashOf(all))
	if !ok || !bytes.Equal(got, all) {
		t.Fatalf("上游 blob 不一致：存在=%v 长度=%d", ok, len(got))
	}
}

// 问题 3 第 5 点：读取失败时，尚未处理的暂存字节必须原样放回会话。
func TestStreamRunRestoresUnconsumedPendingOnReadError(t *testing.T) {
	reg := registrytest.New()
	defer reg.Close()

	streamer, _ := newTestStreamer(t, reg)
	sess := NewSession("s1", "repo", "subj")
	start := startUploadForTest(t, streamer, sess, "repo")

	pending := bytes.Repeat([]byte("p"), 5000)
	sess.SetPending(pending)

	// 请求体立刻失败：暂存尾部一个字节都还没交给 sendChunk。
	_, err := streamer.Run(context.Background(), sess, StreamOptions{
		Repo:          "repo",
		Location:      start,
		Body:          errReader{errors.New("boom")},
		ContentLength: -1,
	})
	if !errors.Is(err, ErrClientBodyTruncated) {
		t.Fatalf("读取失败应返回 ErrClientBodyTruncated，实际 %v", err)
	}
	if got := sess.PendingBytes(); !bytes.Equal(got, pending) {
		t.Fatalf("暂存尾部必须原样放回：得到 %d 字节", len(got))
	}
	if got := sess.ClientOffset(); got != int64(len(pending)) {
		t.Fatalf("客户端可见进度应仍为 %d，实际 %d", len(pending), got)
	}
}

// 问题 3 第 5 点：读取失败时只放回「尚未交给 sendChunk」的暂存字节；
// 已成功发送（并被上游确认）的部分不得重复放回。
func TestStreamRunRestoresOnlyUnconsumedPending(t *testing.T) {
	reg := registrytest.New()
	defer reg.Close()

	streamer, _ := newTestStreamer(t, reg)
	sess := NewSession("s1", "repo", "subj")
	start := startUploadForTest(t, streamer, sess, "repo")

	// 暂存尾部比一个分片还长：首块（64KiB）完全来自暂存数据并被确认，
	// 剩下 4464 字节仍未处理。
	pending := bytes.Repeat([]byte("p"), 70000)
	sess.SetPending(pending)
	rest := pending[64<<10:]

	// 第二块读到 10000 字节后读取失败：其中只有 4464 字节属于未消费的暂存尾部，
	// 其余来自请求体（同为未发送数据，不进入暂存）。放回量必须被裁剪到 4464。
	body := io.MultiReader(
		bytes.NewReader(bytes.Repeat([]byte("x"), 10000)),
		errReader{errors.New("boom")},
	)
	_, err := streamer.Run(context.Background(), sess, StreamOptions{
		Repo:          "repo",
		Location:      start,
		Body:          body,
		ContentLength: -1,
	})
	if !errors.Is(err, ErrClientBodyTruncated) {
		t.Fatalf("读取失败应返回 ErrClientBodyTruncated，实际 %v", err)
	}
	if got := sess.ConfirmedOffset(); got != 64<<10 {
		t.Fatalf("已发送分片应被上游确认，实际确认偏移 %d", got)
	}
	if got := sess.PendingBytes(); !bytes.Equal(got, rest) {
		t.Fatalf("只应放回未处理的 %d 字节，实际 %d 字节且内容一致=%v",
			len(rest), len(got), bytes.Equal(got, rest))
	}
}

// 问题 3 第 6 点：sendChunk 因 ctx 取消返回时不得把暂存尾部放回会话
// （该块命运未知，交给下一次状态查询按上游真实进度修正）。
func TestStreamRunKeepsPendingOnCancelledContext(t *testing.T) {
	reg := registrytest.New()
	defer reg.Close()
	// 上游 PATCH 延迟响应，留出取消的时间窗。
	reg.InjectPatchFault(registrytest.Fault{Delay: 300 * time.Millisecond})

	streamer, _ := newTestStreamer(t, reg)
	sess := NewSession("s1", "repo", "subj")
	start := startUploadForTest(t, streamer, sess, "repo")

	pending := bytes.Repeat([]byte("q"), 5000)
	sess.SetPending(pending)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	_, err := streamer.Run(ctx, sess, StreamOptions{
		Repo:          "repo",
		Location:      start,
		Body:          bytes.NewReader(bytes.Repeat([]byte("r"), 10000)),
		ContentLength: 10000,
		Final:         false,
	})
	time.Sleep(50 * time.Millisecond)
	if err == nil {
		t.Fatal("取消后 Run 应返回错误")
	}
	// 该块命运未知：暂存尾部已被取走，不得重新放回（否则会重复发送）。
	if got := sess.Snapshot().Pending; got != 0 {
		t.Fatalf("取消路径不得把暂存尾部放回会话，实际残留 %d 字节", got)
	}
}

// 问题 4：已确认恰好 1 字节时，上游状态 `0-0` 与本地记录吻合，必须继续发送而不是失败。
func TestStreamDisambiguateOneByteNotRegression(t *testing.T) {
	reg := registrytest.New()
	defer reg.Close()
	// 空会话/1 字节会话的状态查询都返回 0-0（Zot 行为）。
	reg.StatusRange0OnEmpty = true

	streamer, _ := newTestStreamer(t, reg)
	sess := NewSession("s1", "repo", "subj")
	start := startUploadForTest(t, streamer, sess, "repo")

	one := []byte{0x2a}
	if _, err := streamer.Run(context.Background(), sess, StreamOptions{
		Repo: "repo", Location: start, Body: bytes.NewReader(one), ContentLength: -1, Final: false,
	}); err != nil {
		t.Fatalf("1 字节 Run 失败: %v", err)
	}
	oneLoc := reg.PatchBodySizes()
	if len(oneLoc) != 1 || oneLoc[0] != 1 {
		t.Fatalf("应发出 1 字节分片，实际 %v", oneLoc)
	}
	if got := sess.ConfirmedOffset(); got != 1 {
		t.Fatalf("应确认 1 字节，实际 %d", got)
	}

	// 后续 PATCH 首次 500，重试前的状态查询得到 0-0。
	reg.InjectPatchFault(registrytest.Fault{Status: http.StatusInternalServerError})
	rest := bytes.Repeat([]byte("x"), 3000)
	if _, err := streamer.Run(context.Background(), sess, StreamOptions{
		Repo: "repo", Location: start, Body: bytes.NewReader(rest), ContentLength: -1, Final: false,
	}); err != nil {
		t.Fatalf("已确认 1 字节的会话必须能继续发送，实际 %v", err)
	}
	if got := sess.ConfirmedOffset(); got != 1+int64(len(rest)) {
		t.Fatalf("确认偏移应为 %d，实际 %d", 1+len(rest), got)
	}
}

// 问题 5：上游部分确认（202 短 Range）不得消耗失败重试额度。
func TestStreamPartialWritesDoNotConsumeRetries(t *testing.T) {
	reg := registrytest.New()
	defer reg.Close()

	streamer, _ := newTestStreamer(t, reg)
	sess := NewSession("s1", "repo", "subj")
	start := startUploadForTest(t, streamer, sess, "repo")

	// 连续两次部分写入：max_retries=1 时不应被判为耗尽。
	reg.InjectPatchFault(registrytest.Fault{AcceptPrefix: 16 << 10})
	reg.InjectPatchFault(registrytest.Fault{AcceptPrefix: 16 << 10})

	data := bytes.Repeat([]byte("z"), 64<<10)
	res, err := streamer.Run(context.Background(), sess, StreamOptions{
		Repo: "repo", Location: start, Body: bytes.NewReader(data), ContentLength: -1, Final: false,
	})
	if err != nil {
		t.Fatalf("部分写入不得耗尽重试额度，实际 %v", err)
	}
	if res.Retries != 0 {
		t.Fatalf("有效部分写入不应计入重试次数，实际 %d", res.Retries)
	}
	if got := sess.ConfirmedOffset(); got != int64(len(data)) {
		t.Fatalf("确认偏移应为 %d，实际 %d", len(data), got)
	}
}

// 问题 9.2：写入重试耗尽后仍允许一次只读 HEAD 确认（max_retries=0 时同样进行）。
func TestStreamFinalizeReadOnlyConfirmWhenRetriesDisabled(t *testing.T) {
	reg := registrytest.New()
	defer reg.Close()

	streamer, _ := newTestStreamer(t, reg)
	streamer.cfg.MaxRetries = 0
	sess := NewSession("s1", "repo", "subj")
	start := startUploadForTest(t, streamer, sess, "repo")

	data := []byte("payload")
	if _, err := streamer.Run(context.Background(), sess, StreamOptions{
		Repo: "repo", Location: start, Body: bytes.NewReader(data), ContentLength: -1, Final: true,
	}); err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	// PUT 已提交但响应丢失。
	reg.InjectPutFault(registrytest.Fault{CommitBeforeDrop: true})
	if err := streamer.Finalize(context.Background(), sess, "repo", "", mustDigest(t, data)); err != nil {
		t.Fatalf("耗尽后只读确认应成功，实际 %v", err)
	}
	if sess.CurrentState() != StateComplete {
		t.Fatalf("会话应为 COMPLETE，实际 %s", sess.CurrentState())
	}
}

// 防御：最终 PUT 前存在暂存尾部必须明确失败。
func TestStreamFinalizeRejectsPendingTail(t *testing.T) {
	reg := registrytest.New()
	defer reg.Close()
	streamer, _ := newTestStreamer(t, reg)
	sess := NewSession("s1", "repo", "subj")
	sess.SetUpstream("https://127.0.0.1:1/v2/repo/blobs/uploads/x", "")
	sess.SetPending([]byte("tail"))
	if err := streamer.Finalize(context.Background(), sess, "repo", "", mustDigest(t, []byte("x"))); err == nil {
		t.Fatal("存在暂存尾部时 Finalize 必须失败")
	}
}

// 问题 7（流式侧）：已知声明长度但底层干净 EOF 且字节不足时，残缺尾块必须在发送前拒绝。
func TestStreamRejectsShortKnownLengthBeforeSend(t *testing.T) {
	reg := registrytest.New()
	defer reg.Close()
	streamer, _ := newTestStreamer(t, reg)
	sess := NewSession("s1", "repo", "subj")
	start := startUploadForTest(t, streamer, sess, "repo")

	// 声明 3 字节，底层只给 2 字节后干净 EOF（服务端用 LimitReader 包裹的典型场景）。
	_, err := streamer.Run(context.Background(), sess, StreamOptions{
		Repo:          "repo",
		Location:      start,
		Body:          bytes.NewReader([]byte{1, 2}),
		ContentLength: 3,
		Final:         false,
	})
	if !errors.Is(err, ErrClientBodyTruncated) {
		t.Fatalf("字节不足应返回 ErrClientBodyTruncated，实际 %v", err)
	}
	if got := reg.PatchCount(); got != 0 {
		t.Fatalf("残缺尾块不得先被发出，上游 PATCH 数应为 0，实际 %d", got)
	}
	if got := sess.ClientOffset(); got != 0 {
		t.Fatalf("不得推进任何进度，实际 %d", got)
	}
}

// startUploadForTest 在 mock 上游创建上传会话并返回 Location。
func startUploadForTest(t *testing.T, streamer *Streamer, sess *Session, repo string) *url.URL {
	t.Helper()
	start, err := streamer.up.StartUpload(context.Background(), repo, "")
	if err != nil {
		t.Fatalf("创建上游会话失败: %v", err)
	}
	sess.SetUpstream(start.Location.String(), start.UUID)
	sess.SetChunkMin(start.ChunkMin)
	return start.Location
}

func mustDigest(t *testing.T, b []byte) digest.Digest {
	t.Helper()
	d, err := digest.Parse(HashOf(b))
	if err != nil {
		t.Fatalf("解析 digest 失败: %v", err)
	}
	return d
}
