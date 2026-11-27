package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/liushidai/ocichunk/internal/observability"
	"github.com/liushidai/ocichunk/internal/registry"
)

// handleBase 处理 GET/HEAD /v2/，保留上游认证 challenge。
func (s *Server) handleBase(w http.ResponseWriter, r *http.Request, clientAuth string) {
	if r.Method != httpMethodGet && r.Method != httpMethodHead {
		writeOCIError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "仅支持 GET/HEAD")
		return
	}
	// /v2/ 的响应体很小，整个请求都可以落在 request_timeout 之内。
	ctx, d := s.withUpstreamDeadline(r.Context())
	defer d.done()

	token, err := s.upAuth.Apply(clientAuth)
	if err != nil {
		writeOCIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "上游凭证不可用")
		return
	}
	req, err := s.client.NewRequest(ctx, registry.Request{
		Method: r.Method,
		Path:   "/v2/",
		Auth:   token,
		Kind:   registry.KindBase,
	})
	if err != nil {
		writeOCIError(w, http.StatusBadGateway, "UPSTREAM_ERROR", "构造上游请求失败")
		return
	}
	resp, err := s.client.Do(req)
	// 响应头已收到（或已失败），此后响应体不再受超时约束。
	d.stop()
	if err != nil {
		s.writeUpstreamCallError(w, r, d, err, "UPSTREAM_UNAVAILABLE", "上游不可达")
		return
	}
	defer registry.CloseBody(resp)
	// 保留 WWW-Authenticate 与响应体，让 BuildKit 能正常发起 Basic 认证。
	copyHeaders(w.Header(), resp.Header, nil)
	w.WriteHeader(resp.StatusCode)
	relayBody(w, r, resp.Body)
}

// errBodyTooLarge 表示未知长度的转发请求体超过 max_request_bytes。
var errBodyTooLarge = errors.New("请求体超过配置上限")

// forward 透明转发普通 OCI 请求（Manifest、tags、referrers、Blob 读取与删除等）。
//
// 请求体一律受 upload.max_request_bytes 约束，确保 CF 方向绝不出现超限或截断的请求：
//   - 已知长度：超过上限立即返回 413，不接触上游；
//   - 未知长度（Transfer-Encoding: chunked）：先读入有界缓冲完整校验，再以确定的
//     Content-Length 转发；超限同样返回 413，且一个字节都不会发往上游。
//
// 响应体不受此限制：Blob 下载由客户端按需拉取。
func (s *Server) forward(w http.ResponseWriter, r *http.Request, route Route, clientAuth string) {
	log := observability.Logger(r.Context())

	maxBody := s.cfg.Upload.MaxRequestBytes
	if r.ContentLength > maxBody {
		writeOCIError(w, http.StatusRequestEntityTooLarge, "TOO_LARGE", "请求体超过配置上限")
		return
	}
	token, err := s.upAuth.Apply(clientAuth)
	if err != nil {
		writeOCIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "上游凭证不可用")
		return
	}
	var body io.Reader = r.Body
	contentLength := contentLengthFor(r)
	// release 安全网：无论后续走哪条路径（含 NewRequest 失败、传输层异常未关闭请求体），
	// 都保证缓冲租约被释放。Once 保护使重复调用无害。
	release := func() {}
	defer func() { release() }()
	if r.ContentLength < 0 {
		buffered, rel, err := s.readBoundedBody(r.Context(), r, maxBody)
		release = rel
		switch {
		case err == nil:
			// 让缓冲的生命周期与上游请求体绑定：传输层关闭请求体时才归还租约。
			body = &bufferedBody{Reader: bytes.NewReader(buffered), release: rel}
			contentLength = int64(len(buffered))
		case errors.Is(err, errBodyTooLarge):
			writeOCIError(w, http.StatusRequestEntityTooLarge, "TOO_LARGE", "请求体超过配置上限")
			return
		case r.Context().Err() != nil:
			// 客户端已断开，无法写响应。
			return
		default:
			log.Warn("读取转发请求体失败", "error", err.Error())
			writeOCIError(w, http.StatusBadRequest, badBodyCode(route.Kind), "请求体读取失败")
			return
		}
	}

	// 上游调用受 request_timeout 约束：从发出请求到收到响应头；响应体的流式转发不受约束。
	callCtx, d := s.withUpstreamDeadline(r.Context())
	defer d.done()

	req, err := s.client.NewRequest(callCtx, registry.Request{
		Method:   r.Method,
		Path:     route.RepoPath,
		RawQuery: r.URL.RawQuery,
		Header:   forwardedHeaders(r.Header),
		Body:     body,
		// 保持原始 Content-Length 语义，避免改变 MANIFEST 大小语义。
		ContentLength: contentLength,
		Auth:          token,
		Kind:          route.Kind,
	})
	if err != nil {
		if errors.Is(err, registry.ErrRequestTooLarge) {
			writeOCIError(w, http.StatusRequestEntityTooLarge, "TOO_LARGE", "请求体超过配置上限")
			return
		}
		log.Warn("构造转发请求失败", "error", err.Error())
		writeOCIError(w, http.StatusBadGateway, "UPSTREAM_ERROR", "构造上游请求失败")
		return
	}
	resp, err := s.client.Do(req)
	// 响应头已收到（或已失败），此后响应体不再受超时约束。
	d.stop()
	if err != nil {
		log.Warn("上游请求失败", "error", err.Error())
		s.writeUpstreamCallError(w, r, d, err, "UPSTREAM_UNAVAILABLE", "上游不可达")
		return
	}
	defer registry.CloseBody(resp)

	if err := s.rewriteLocationHeader(req.URL, resp.Header); err != nil {
		log.Warn("拒绝外域 Location", "error", err.Error(), "repo", route.Repo)
		writeOCIError(w, http.StatusBadGateway, "FOREIGN_LOCATION", "上游返回了非受信 Location")
		return
	}
	if err := s.rewriteLinkHeader(req.URL, resp.Header); err != nil {
		log.Warn("拒绝外域 Link", "error", err.Error(), "repo", route.Repo)
		writeOCIError(w, http.StatusBadGateway, "FOREIGN_LOCATION", "上游返回了非受信 Link")
		return
	}
	copyHeaders(w.Header(), resp.Header, nil)
	w.WriteHeader(resp.StatusCode)
	relayBody(w, r, resp.Body)
}

func contentLengthFor(r *http.Request) int64 {
	if r.ContentLength >= 0 {
		return r.ContentLength
	}
	return -1
}

// badBodyCode 按请求类别选择「请求体不可读」的 OCI 错误码。
func badBodyCode(kind registry.RequestKind) string {
	if kind == registry.KindManifest {
		return "MANIFEST_INVALID"
	}
	return "UNSUPPORTED"
}

// bufferedBody 把一个已完整读入内存的请求体包装成 io.ReadCloser。
//
// Go 的 http.Client.Do 保证会且只会关闭非 nil 的请求体（net/http 文档：请求体在正常写完
// 或出错后都由传输层关闭），因此 Close 是「传输层不再引用该缓冲」的精确时点，缓冲租约
// 就在此刻归还，而不是在读取完成时。
type bufferedBody struct {
	*bytes.Reader
	release func()
}

func (b *bufferedBody) Close() error {
	b.release()
	return nil
}

// readBoundedBody 把未知长度的请求体读入内存，最多读取 limit+1 字节用于判断是否超限。
// 同一时刻只缓冲一个这样的请求体（bodySem），保证额外内存上限约为 max_request_bytes。
//
// 返回的 release 用于归还 bodySem 租约，调用方必须保证它在缓冲不再被上游请求引用后
// 被调用（由安全网 defer 兜底）。返回 errBodyTooLarge 表示超限：此时不会有任何字节被
// 发往上游。
func (s *Server) readBoundedBody(ctx context.Context, r *http.Request, limit int64) ([]byte, func(), error) {
	var once sync.Once
	release := func() {}
	select {
	case s.bodySem <- struct{}{}:
		release = func() { once.Do(func() { <-s.bodySem }) }
	case <-ctx.Done():
		return nil, release, ctx.Err()
	}

	var buf []byte
	tmp := make([]byte, 32<<10)
	for {
		n, err := r.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if int64(len(buf)) > limit {
			return nil, release, errBodyTooLarge
		}
		if err == io.EOF {
			return buf, release, nil
		}
		if err != nil {
			return nil, release, err
		}
	}
}

// relayBody 把上游响应体流式转发给下游。
//
// 响应头此时通常已经发出，若上游响应体读取失败（且不是客户端断开导致的），只能中止
// 下游连接让客户端感知传输失败：http.ErrAbortHandler 会被 net/http 静默处理并关闭连接
// （HTTP/1.1）或重置流（HTTP/2），不会打印 panic 堆栈。绝不能只记日志后正常返回，
// 那会让客户端把被截断的下载当成完整内容。
func relayBody(w http.ResponseWriter, r *http.Request, body io.Reader) {
	if _, err := io.Copy(w, body); err != nil {
		if r.Context().Err() != nil {
			// 客户端已断开：无需也无法再通知它。
			return
		}
		observability.Logger(r.Context()).Warn("响应体转发中断，中止下游连接", "error", err.Error())
		panic(http.ErrAbortHandler)
	}
}
