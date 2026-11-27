package upload

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/liushidai/ocichunk/internal/digest"
)

// Streamer 把客户端 body 转换为顺序的上游 PATCH 分片。
type Streamer struct {
	up      *Upstream
	cfg     Config
	manager *Manager
}

// Config 是上传器运行参数（从 config.UploadConfig 提取，便于测试）。
type Config struct {
	ChunkBytes     int64
	MaxRequest     int64
	MaxRetries     int
	RetryBase      time.Duration
	RetryMax       time.Duration
	RequestTimeout time.Duration
}

// NewStreamer 创建上传器。
func NewStreamer(up *Upstream, cfg Config, m *Manager) *Streamer {
	return &Streamer{up: up, cfg: cfg, manager: m}
}

func (s *Streamer) retryConfig() retryConfig {
	return retryConfig{
		maxRetries: s.cfg.MaxRetries,
		base:       s.cfg.RetryBase,
		max:        s.cfg.RetryMax,
		sleep:      SleepCtx,
		now:        time.Now,
	}
}

// Result 描述一次上传推进的结果。
type Result struct {
	Confirmed int64
	Chunks    int64
	BytesSent int64
	Retries   int64
	// Location 是最新上游 Location（仅供内部调试，绝不直接返回客户端）。
	Location *url.URL
}

// StreamOptions 是一次流式推进的参数。
type StreamOptions struct {
	Repo       string
	ClientAuth string
	// Location 是当前已知上游上传 URL。
	Location *url.URL
	// Body 是客户端剩余字节。
	Body io.Reader
	// ContentLength 是客户端声明的请求体长度；-1 表示未知长度。
	// 已知长度时会核对实际读取量，提前结束一律视为截断。
	// 会话里暂存的尾部会在本次请求体之前发送，因此核对的是
	// 「暂存尾部 + 本次请求体」的总字节数。
	ContentLength int64
	// Final 表示本次请求结束时需要发起最终 PUT，即本请求会结束整个 Blob
	// （带 body 的最终 PUT、单次 POST）。只有此时请求体的最后一块才是 Blob 末块。
	Final    bool
	BlobHash digest.Digest
	// Probe 是当前待发送分片的完整内容，仅在消歧时需要其首字节。
	Probe []byte
}

// defaultChunkBytes 是未配置分片长度时的兜底值（16 MiB）。
const defaultChunkBytes = 16 << 20

// Run 执行分片上传。
//
// 关键不变量：
//   - 每次只读取一个分片（长度见 planChunkSize），绝不缓冲整个 blob；
//   - 分片内容在上游确认前一直保留在内存，可安全重发；
//   - 重试前先查询真实偏移，绝不盲目重复发送；
//   - 只有全部字节确认后才返回成功；客户端请求体截断时明确失败。
//
// 「请求尾部」与「Blob 末块」不是一回事：PATCH 结束时代理无法知道 Blob 是否结束，
// 只有请求本身会结束整个 Blob（带 body 的最终 PUT、单次 POST，即 opts.Final）时，
// 请求体的最后一块才是 Blob 末块。其他情况下小于上游最小分片要求的请求尾部不能作为
// 独立分片发给上游，而是暂存到会话（Session.pending），在下一次请求体之前发送。
// 暂存尾部每个会话最多 minLen-1 字节（且小于分片长度），只在严格上游公布最小分片
// 要求时出现；它不计入 confirmed，但计入向客户端公布的进度（ClientOffset）。
func (s *Streamer) Run(ctx context.Context, sess *Session, opts StreamOptions) (Result, error) {
	res := Result{}
	snap := sess.Snapshot()
	res.Confirmed = snap.Confirmed
	loc := opts.Location
	if loc == nil && snap.UpstreamURL != "" {
		parsed, err := url.Parse(snap.UpstreamURL)
		if err != nil {
			return res, fmt.Errorf("会话中的上游 Location 损坏: %w", err)
		}
		loc = parsed
	}
	if loc == nil {
		return res, errors.New("缺少上游上传 Location")
	}
	// 分片长度取配置值与上游最小分片要求中的较大者；最小值超过代理上限时无法满足。
	chunkSize, err := s.planChunkSize(snap.ChunkMin)
	if err != nil {
		sess.SetState(StateFailed, "上游最小分片要求超出代理上限")
		return res, err
	}
	buf := make([]byte, chunkSize)

	// 取走上一次请求暂存的尾部，拼在本次请求体之前一起发送（顺序流不变）。
	// 立即从会话中移除：本次 Run 独占会话，成功发送后不应残留；读取失败时只把
	// 尚未处理的字节放回（见 restorePending）。
	pending := sess.PendingBytes()
	sess.SetPending(nil)
	var stream io.Reader = opts.Body
	if len(pending) > 0 {
		stream = io.MultiReader(bytes.NewReader(pending), opts.Body)
	}
	// 分片长度已由 buf 的大小决定；maxRead 置 0，否则重新规划放大缓冲后仍会按旧长度读取。
	reader := NewBodyReader(stream, 0)
	sess.MarkStreaming()

	// expected 是本次要发送的总字节数：暂存尾部 + 本次请求体；-1 表示未知长度。
	expected := opts.ContentLength
	if expected >= 0 {
		expected += int64(len(pending))
	}
	minLen := sessionChunkMin(sess)

	var total int64
	// pendingConsumed 是已交给 sendChunk 的 pending 字节数：读失败时只需把尚未处理的
	// 这部分暂存字节放回会话（已处理的分片要么已被上游确认、要么已重新暂存）。
	pendingConsumed := int64(0)
	restorePending := func(n int) {
		left := int64(len(pending)) - pendingConsumed
		if left <= 0 {
			return
		}
		restore := int64(n)
		if restore > left {
			restore = left
		}
		if restore <= 0 {
			return
		}
		sess.SetPending(pending[pendingConsumed : pendingConsumed+restore])
	}

	for {
		n, readErr := reader.ReadChunk(buf)
		if readErr != nil && readErr != io.EOF {
			// 客户端请求体截断或读取失败：残缺的尾块绝不能当作正常数据发送，
			// 也不能推进确认偏移。此前已完整读取并确认的分片保持有效。
			sess.AbandonHash()
			sess.MarkOpen()
			restorePending(n)
			if errors.Is(readErr, io.ErrUnexpectedEOF) {
				return res, fmt.Errorf("%w: 请求体在声明长度内提前结束", ErrClientBodyTruncated)
			}
			return res, fmt.Errorf("%w: 读取失败: %v", ErrClientBodyTruncated, readErr)
		}
		// tail：本块是本次读取（暂存尾部 + 请求体）的最后一块。
		tail := readErr == io.EOF
		// last：本块是整个 Blob 的末块。只有请求本身结束整个 Blob 时才成立，
		// PATCH 的请求尾部不能据此豁免上游最小分片要求。
		last := tail && opts.Final
		if tail && expected >= 0 && total+int64(n) < expected {
			// 已知声明长度却提前干净结束：残缺尾块必须在发送前拒绝，不能先发再报错。
			sess.AbandonHash()
			sess.MarkOpen()
			restorePending(n)
			return res, fmt.Errorf("%w: 声明 %d 字节，实际读取 %d 字节", ErrClientBodyTruncated, expected, total+int64(n))
		}
		if n > 0 {
			if tail && !last && minLen > 0 && int64(n) < minLen {
				// 请求不结束整个 Blob，且尾部不足以作为独立分片：暂存到下一次请求。
				// 它不计入 confirmed，但已由代理接收（客户端可见进度包含它）。
				sess.SetPending(buf[:n])
				total += int64(n)
				break
			}
			opts.Probe = buf[:n]
			if err := s.sendChunk(ctx, sess, &res, loc, opts, buf[:n], tail, last); err != nil {
				return res, err
			}
			loc = res.Location
			total += int64(n)
			pendingConsumed = total
			if pendingConsumed > int64(len(pending)) {
				pendingConsumed = int64(len(pending))
			}
		}
		if tail {
			break
		}
		// 上游可能在 PATCH 响应中才公布最小分片长度：按最新约束规划后续分片。
		size, err := s.planChunkSize(sessionChunkMin(sess))
		if err != nil {
			sess.SetState(StateFailed, "上游最小分片要求超出代理上限")
			return res, err
		}
		if size != int64(len(buf)) {
			buf = make([]byte, size)
		}
		minLen = sessionChunkMin(sess)
	}
	if expected >= 0 && total != expected {
		// 双保险：即使底层以「干净 EOF」报告提前结束，声明长度与实际读取量不符也是截断。
		sess.AbandonHash()
		sess.MarkOpen()
		return res, fmt.Errorf("%w: 声明 %d 字节，实际读取 %d 字节", ErrClientBodyTruncated, expected, total)
	}
	sess.MarkOpen()
	return res, nil
}

// planChunkSize 返回实际分片长度：取配置值与上游最小分片要求中的较大者。
// 最小值超过 max_request 时代理无法满足，返回 ErrChunkTooSmall。
func (s *Streamer) planChunkSize(chunkMin int64) (int64, error) {
	size := s.cfg.ChunkBytes
	if size <= 0 {
		size = defaultChunkBytes
	}
	if chunkMin > 0 {
		if err := CheckChunkMin(chunkMin, s.cfg.MaxRequest); err != nil {
			return 0, err
		}
		if chunkMin > size {
			size = chunkMin
		}
	}
	return size, nil
}

// rememberLocation 统一记录最新上游 Location：既写入本次结果供后续分片使用，
// 也写入会话供后续请求与最终 PUT 使用（规格 7.1：上游 Location 每次可能变化，
// 不能重复使用旧 URL）。loc 为 nil 时不做任何事；uuid 为空时保留会话中的原值。
func rememberLocation(sess *Session, res *Result, loc *url.URL, uuid string) {
	if loc == nil {
		return
	}
	res.Location = loc
	sess.SetUpstream(loc.String(), uuid)
}

// handleRemainder 处理部分写入后的剩余后缀：
//   - last（整个 Blob 的末块）→ 任意长度，照常发送；
//   - tail && !last（本次请求读到的最后一块，但不是 Blob 末块）→ 不足最小分片
//     要求时暂存到会话（stashed=true），由下一次请求体之前或最终 PUT 发送，
//     而不是硬发一个会被严格上游拒绝的小分片；
//   - 中间块 → 必须满足上游最小分片要求，否则明确失败。
func handleRemainder(sess *Session, remaining []byte, tail, last bool) (stashed bool, err error) {
	if last {
		return false, nil
	}
	minLen := sessionChunkMin(sess)
	if minLen <= 0 || int64(len(remaining)) >= minLen {
		return false, nil
	}
	if tail {
		// 请求尾部不是 Blob 末块：暂存，绝不作为独立分片发送。
		sess.SetPending(remaining)
		return true, nil
	}
	sess.SetState(StateFailed, "部分写入后的剩余后缀小于上游最小分片要求")
	return false, fmt.Errorf("%w: 部分写入后剩余 %d 字节，上游要求至少 %d", ErrChunkTooSmall, len(remaining), minLen)
}

// sendChunk 上传一个分片，内部完成重试与偏移协调。
//
// tail 表示本块是本次请求读到的最后一块（readErr == io.EOF 的那块）；
// last 表示本块是整个 Blob 的末块（只有 opts.Final 时才可能为真）。
// 两者必须分开：请求尾部不是 Blob 末块，不能按末块豁免上游最小分片要求。
func (s *Streamer) sendChunk(ctx context.Context, sess *Session, res *Result, loc *url.URL, opts StreamOptions, data []byte, tail, last bool) error {
	if len(data) == 0 {
		return nil
	}
	cfg := s.retryConfig()
	start := res.Confirmed
	sess.Touch()

	var lastErr error
	// attempt 是已消耗的失败重试次数；只有失败（需要退避重试的错误）才增加。
	attempt := 0
	// needStatus 表示下一轮发送之前必须先查询上游真实状态。
	needStatus := false
	// partials 统计上游部分写入后的继续发送次数，独立于重试配额，
	// 防止上游持续吞掉少量字节导致无界循环。
	partials := 0
	for {
		if needStatus {
			if attempt >= cfg.maxRetries {
				break
			}
			attempt++
			res.Retries++
			delay := cfg.backoff(attempt, retryAfterOf(lastErr))
			if err := cfg.sleep(ctx, delay); err != nil {
				return err
			}
			// 重试前先查询真实状态，避免盲目重发。
			status, err := s.up.QueryStatus(ctx, loc, opts.ClientAuth)
			if err != nil {
				lastErr = err
				if !IsRetryable(err) {
					sess.SetState(StateFailed, "查询上游上传状态失败")
					return err
				}
				// 状态未知：本轮不发送，下一轮继续退避 + 查询。
				continue
			}
			if status.Location != nil {
				// 状态响应携带最新 Location：后续重发与最终 PUT 都必须使用它。
				loc = status.Location
			}
			rememberLocation(sess, res, loc, status.UUID)
			resolved, err := s.reconcile(ctx, sess, res, loc, status, start, int64(len(data)), opts)
			if err != nil {
				lastErr = err
				if !IsRetryable(err) {
					return err
				}
				continue
			}
			loc = resolved
			rememberLocation(sess, res, loc, "")
			if res.Confirmed >= start+int64(len(data)) {
				// 上游已完整写入，不再重发。
				sess.HashBytes(start, data)
				return nil
			}
			if res.Confirmed > start {
				// 部分写入：从剩余后缀继续。
				skipped := res.Confirmed - start
				data = data[skipped:]
				start = res.Confirmed
				stashed, err := handleRemainder(sess, data, tail, last)
				if err != nil {
					return err
				}
				if stashed {
					return nil
				}
			}
			needStatus = false
		}

		patchRes, err := s.up.Patch(ctx, loc, opts.ClientAuth, start, data)
		if err != nil {
			lastErr = err
			if patchRes.Location != nil {
				// 上游即使返回错误，也可能已给出新的 Location。
				rememberLocation(sess, res, patchRes.Location, patchRes.UUID)
				loc = patchRes.Location
			}
			var ue *UpstreamError
			if errors.As(err, &ue) {
				switch ue.Kind {
				case ErrKindAuth, ErrKindTooLarge, ErrKindForeign:
					sess.SetState(StateFailed, terminalMessage(ue))
					return err
				case ErrKindRange:
					// 查询状态后重试。
					sess.SetState(StateReconcile, "")
					needStatus = true
					continue
				}
			}
			if !IsRetryable(err) {
				sess.SetState(StateFailed, terminalMessage(err))
				return err
			}
			needStatus = true
			continue
		}

		if patchRes.Location != nil {
			loc = patchRes.Location
		}
		rememberLocation(sess, res, loc, patchRes.UUID)
		if patchRes.Confirmed < start {
			lastErr = &UpstreamError{Kind: ErrKindRange, Message: "上游确认偏移回退"}
			needStatus = true
			continue
		}
		if patchRes.Confirmed > start {
			// 记录本次新确认字节的哈希。
			sess.HashBytes(start, data[:patchRes.Confirmed-start])
			if err := sess.Confirm(patchRes.Confirmed); err != nil {
				return err
			}
		}
		if patchRes.ChunkMin > 0 {
			if err := CheckChunkMin(patchRes.ChunkMin, s.cfg.MaxRequest); err != nil {
				sess.SetState(StateFailed, "上游最小分片要求超出代理上限")
				return err
			}
			sess.SetChunkMin(patchRes.ChunkMin)
		}
		res.Confirmed = patchRes.Confirmed

		// 整块已确认，本分片完成。
		if patchRes.Confirmed == start+int64(len(data)) {
			res.Chunks++
			res.BytesSent += int64(len(data))
			s.manager.RecordProgress(1, int64(len(data)))
			return nil
		}

		// 上游只接受了部分字节（202 + 更短的 Range）。剩余后缀必须继续发送，
		// 绝不能直接返回成功，否则会静默丢弃剩余数据。
		accepted := patchRes.Confirmed - start
		if accepted == 0 {
			// 202 却没有任何进展：协议异常，重发同样数据不会改善。
			sess.SetState(StateFailed, "上游未确认任何新字节")
			return &UpstreamError{Kind: ErrKindRange, Message: "上游返回 202 但确认偏移未前进"}
		}
		remaining := data[accepted:]
		// 剩余后缀若不是 Blob 末块，必须满足上游最小分片要求；请求尾部可暂存。
		stashed, err := handleRemainder(sess, remaining, tail, last)
		if err != nil {
			return err
		}
		if stashed {
			return nil
		}
		data = remaining
		start = patchRes.Confirmed
		// 部分写入是上游正常行为：不消耗重试额度，也无需退避或查询状态，
		// 直接继续发送剩余后缀（仍受 maxPartialWrites 的无界推进保护）。
		partials++
		if partials > maxPartialWrites {
			sess.SetState(StateFailed, "上游分片写入推进次数异常")
			return fmt.Errorf("上游连续部分写入超过 %d 次", maxPartialWrites)
		}
		needStatus = false
		continue
	}
	sess.SetState(StateFailed, "分片重试次数耗尽")
	if lastErr == nil {
		lastErr = errors.New("分片上传失败")
	}
	return fmt.Errorf("分片重试次数耗尽: %w", lastErr)
}

// reconcile 用上游状态修正本地确认偏移。返回最新可用 Location。
func (s *Streamer) reconcile(ctx context.Context, sess *Session, res *Result, loc *url.URL, st StatusResult, expected int64, sentLen int64, opts StreamOptions) (*url.URL, error) {
	if st.Location != nil {
		loc = st.Location
	}
	if st.Ambiguous {
		return s.disambiguate(ctx, sess, res, loc, expected, sentLen, opts, opts.Probe)
	}
	if st.Confirmed < expected {
		sess.SetState(StateFailed, "上游进度落后于本地确认偏移，可能已丢失数据")
		return loc, &UpstreamError{Kind: ErrKindRange, Message: "上游进度落后于本地记录"}
	}
	if st.Confirmed > expected+sentLen {
		sess.SetState(StateFailed, "上游进度超出本地已知范围")
		return loc, &UpstreamError{Kind: ErrKindRange, Message: "上游进度超出本地已知范围"}
	}
	if err := sess.Confirm(st.Confirmed); err != nil {
		return loc, err
	}
	res.Confirmed = st.Confirmed
	return loc, nil
}

// disambiguate 处理上游 `Range: 0-0` 的歧义：它既可能表示「0 字节」，也可能
// 表示「恰好 1 字节」。绝不直接当作已写 1 字节（规格 8 节）。
//
// 歧义必须结合本地记录判断：
//   - 本地已确认多于 1 字节：上游至多 1 字节，数据已丢失，安全失败；
//   - 本地已确认恰好 1 字节：`0-0` 与本地记录吻合（就是那 1 字节），不是回退，
//     保持本地偏移并继续发送后续数据。这里绝不能改用探针：探针会在 offset 0 写入
//     数据，而首字节早已发出、手里没有它。如果上游真的丢了这一字节，下一次 PATCH
//     会被上游以 416 拒绝，再按既有「查询状态后决定」的流程处理，不会产生错误数据；
//   - 本地为 0 字节：真正的空会话，用 1 字节探针写入真实首字节来确定偏移。
//
// 处理方式：用 1 字节探针在 offset 0 写入。202 表示刚写入 1 字节；416 表示
// 该位置已有数据，再查询一次状态确定真实偏移。任何一种结果都让状态确定。
func (s *Streamer) disambiguate(ctx context.Context, sess *Session, res *Result, loc *url.URL, expected, sentLen int64, opts StreamOptions, data []byte) (*url.URL, error) {
	if expected > 1 {
		// 本地已确认多于 1 字节，上游却只报告至多 1 字节：数据丢失，安全失败。
		sess.SetState(StateFailed, "上游进度落后于本地记录")
		return loc, &UpstreamError{Kind: ErrKindRange, Message: "上游进度落后于本地记录，无法安全恢复"}
	}
	if expected == 1 {
		// 与本地记录吻合：恰好 1 字节，保持本地偏移继续发送（不探针，理由见函数注释）。
		res.Confirmed = expected
		return loc, nil
	}
	if len(data) == 0 {
		return loc, nil
	}
	// 必须写入真实首字节：即使探针“成功”，写入的也是正确的数据。
	probe, err := s.up.Patch(ctx, loc, opts.ClientAuth, 0, data[:1])
	if err == nil {
		if probe.Location != nil {
			loc = probe.Location
		}
		rememberLocation(sess, res, loc, probe.UUID)
		if err := sess.Confirm(1); err != nil {
			return loc, err
		}
		res.Confirmed = 1
		sess.HashBytes(0, data[:1])
		return loc, nil
	}
	if ue, ok := AsUpstreamError(err); ok && ue.Status == http.StatusRequestedRangeNotSatisfiable {
		// 已有 ≥1 字节，查询真实偏移。
		st, serr := s.up.QueryStatus(ctx, loc, opts.ClientAuth)
		if serr != nil {
			// 与主路径一致：只有不可重试的错误才让会话失败。暂态错误（如 503）交给
			// 调用方按重试预算继续；若在此置为 FAILED，当前请求仍会返回 202，而会话
			// 已是终止态并在请求结束时被移除，客户端下一步只能得到 404。
			if !IsRetryable(serr) {
				sess.SetState(StateFailed, "查询上游上传状态失败")
			}
			return loc, serr
		}
		if st.Location != nil {
			loc = st.Location
		}
		rememberLocation(sess, res, loc, st.UUID)
		confirmed := st.Confirmed
		if st.Ambiguous {
			// 仍为 0-0：探针 416 说明恰好已存在 1 字节。
			confirmed = 1
		}
		if confirmed > expected+sentLen {
			sess.SetState(StateFailed, "上游进度超出本地已知范围")
			return loc, &UpstreamError{Kind: ErrKindRange, Message: "上游进度超出本地已知范围"}
		}
		if err := sess.Confirm(confirmed); err != nil {
			return loc, err
		}
		res.Confirmed = confirmed
		return loc, nil
	}
	return loc, err
}

func terminalMessage(err error) string {
	if ue, ok := AsUpstreamError(err); ok {
		switch ue.Kind {
		case ErrKindAuth:
			return "上游认证失败"
		case ErrKindTooLarge:
			return "上游拒绝了过大的请求（413）"
		case ErrKindForeign:
			return "上游 Location 指向外部域，已拒绝"
		}
	}
	return "上游请求失败"
}

func retryAfterOf(err error) time.Duration {
	if ue, ok := AsUpstreamError(err); ok {
		return ue.RetryAfter
	}
	return 0
}

// maxPartialWrites 是单次分片允许的最大「部分写入后继续」次数。
const maxPartialWrites = 64

// sessionChunkMin 读取会话当前的最小分片要求。
func sessionChunkMin(sess *Session) int64 {
	return sess.Snapshot().ChunkMin
}

// retryConfig 描述指数退避 + 抖动。
type retryConfig struct {
	maxRetries int
	base       time.Duration
	max        time.Duration
	sleep      func(context.Context, time.Duration) error
	now        func() time.Time
}

// backoff 计算第 attempt 次重试的等待时间：base * 2^(attempt-1)，带上限与 ±20% 抖动。
func (c retryConfig) backoff(attempt int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		return retryAfter
	}
	if c.base <= 0 {
		return 0
	}
	d := c.base
	for i := 1; i < attempt && d < c.max; i++ {
		d *= 2
	}
	if c.max > 0 && d > c.max {
		d = c.max
	}
	// 抖动：-20% .. +20%
	j := jitterFraction()
	delta := time.Duration(float64(d) * 0.2 * j)
	return d + delta
}

// jitterFraction 返回 [-1, 1) 的随机数。
func jitterFraction() float64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return float64(v%2000)/1000 - 1
}

// Finalize 关闭上游会话。最终 PUT 的响应可能丢失：先 HEAD 目标 blob 确认。
//
// 重试与结果确认严格分开：只有状态查询成功且结果支持重发时才重发 PUT。
// 状态查询失败（可重试）时本轮不发送 PUT；写入重试耗尽后仍做一次只读 HEAD 确认
// （即使 max_retries 为 0），blob 已存在即视为完成。
func (s *Streamer) Finalize(ctx context.Context, sess *Session, repo, clientAuth string, d digest.Digest) error {
	snap := sess.Snapshot()
	if snap.Pending > 0 {
		// 防御：暂存尾部必须由 Run(Final: true) 作为 Blob 末块发出，不能留到最终 PUT。
		sess.SetState(StateFailed, "最终 PUT 前仍有暂存尾部未发送")
		return fmt.Errorf("最终 PUT 前仍有 %d 字节暂存尾部未发送", snap.Pending)
	}
	if snap.Confirmed < 0 {
		return errors.New("非法确认偏移")
	}
	sess.SetState(StateFinalizing, "")
	loc, err := url.Parse(snap.UpstreamURL)
	if err != nil {
		sess.SetState(StateFailed, "上游 Location 损坏")
		return fmt.Errorf("上游 Location 损坏: %w", err)
	}

	cfg := s.retryConfig()
	var lastErr error
	// attempt 是已消耗的写入重试次数；只有失败才增加。
	attempt := 0
	// needStatus 表示下一次发送 PUT 之前必须先成功查询状态并确认可以重发。
	needStatus := false
	for {
		if needStatus {
			if attempt >= cfg.maxRetries {
				break
			}
			attempt++
			if err := cfg.sleep(ctx, cfg.backoff(attempt, retryAfterOf(lastErr))); err != nil {
				return err
			}
			// 响应丢失场景：先确认 blob 是否已经存在。
			exists, herr := s.up.BlobExists(ctx, repo, d, clientAuth)
			if herr == nil && exists {
				sess.SetState(StateComplete, "")
				return nil
			}
			// 会话可能已关闭；查询状态以获取真实偏移。
			status, serr := s.up.QueryStatus(ctx, loc, clientAuth)
			if serr != nil {
				lastErr = serr
				if ue, ok := AsUpstreamError(serr); ok && ue.Status == http.StatusNotFound {
					// 会话不存在：若 blob 已存在则视为完成，否则明确失败。
					exists, herr := s.up.BlobExists(ctx, repo, d, clientAuth)
					if herr == nil && exists {
						sess.SetState(StateComplete, "")
						return nil
					}
					sess.SetState(StateFailed, "上游上传会话已不存在")
					return fmt.Errorf("上游上传会话已不存在: %w", serr)
				}
				if !IsRetryable(serr) {
					sess.SetState(StateFailed, terminalMessage(serr))
					return serr
				}
				// 状态未知：本轮不得重发 PUT，交给下一轮继续退避 + 查询。
				continue
			}
			if status.Location != nil {
				// 状态响应可能携带最新 Location：若仍需重试 PUT，必须使用它。
				loc = status.Location
				sess.SetUpstream(status.Location.String(), status.UUID)
			}
			// 核对进度：只有状态支持重发时才允许重发 PUT。
			local := sess.ConfirmedOffset()
			switch {
			case status.Ambiguous:
				// `0-0` 与本地 ≤1 字节吻合（0 或恰好 1 字节），视为一致。
				if local > 1 {
					sess.SetState(StateFailed, "上游会话进度回退")
					return &UpstreamError{Kind: ErrKindRange, Message: "上游会话进度回退"}
				}
			case status.Confirmed < local:
				sess.SetState(StateFailed, "上游会话进度回退")
				return &UpstreamError{Kind: ErrKindRange, Message: "上游会话进度回退"}
			case status.Confirmed > local:
				// 最终 PUT 里可能已包含尾块；保守地接受上游进度。
				_ = sess.Confirm(status.Confirmed)
			}
			needStatus = false
		}

		_, err := s.up.Finalize(ctx, loc, clientAuth, d.String())
		if err == nil {
			sess.SetState(StateComplete, "")
			return nil
		}
		lastErr = err
		var ue *UpstreamError
		if errors.As(err, &ue) {
			switch ue.Kind {
			case ErrKindAuth, ErrKindForeign:
				sess.SetState(StateFailed, terminalMessage(ue))
				return err
			case ErrKindRange:
				// 416：查询状态后决定，禁止盲目重发。
				needStatus = true
				continue
			}
		}
		if !IsRetryable(err) {
			sess.SetState(StateFailed, terminalMessage(err))
			return err
		}
		needStatus = true
	}

	// 写入重试耗尽：仍做一次受请求超时约束的只读确认（max_retries 为 0 时同样进行）。
	if exists, herr := s.up.BlobExists(ctx, repo, d, clientAuth); herr == nil && exists {
		sess.SetState(StateComplete, "")
		return nil
	}
	sess.SetState(StateFailed, "最终 PUT 重试次数耗尽")
	return fmt.Errorf("最终 PUT 重试次数耗尽: %w", lastErr)
}

// FinalizeExisting 用于客户端 PUT 时最终确认（不携带 body 的场景已在 Run 中处理）。
func (s *Streamer) FinalizeExisting(ctx context.Context, sess *Session, repo, clientAuth string, d digest.Digest) error {
	return s.Finalize(ctx, sess, repo, clientAuth, d)
}

// NewSessionID 生成随机会话 ID（32 位十六进制）。
func NewSessionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// HashOf 计算数据摘要，便于测试。
func HashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
