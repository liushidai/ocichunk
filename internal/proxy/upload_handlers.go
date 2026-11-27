package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/liushidai/ocichunk/internal/config"
	"github.com/liushidai/ocichunk/internal/digest"
	"github.com/liushidai/ocichunk/internal/observability"
	"github.com/liushidai/ocichunk/internal/registry"
	"github.com/liushidai/ocichunk/internal/upload"
)

// handleUpload 处理所有 blob 上传相关请求。
func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request, route Route, clientAuth string) {
	switch r.Method {
	case httpMethodPost:
		s.handleUploadCreate(w, r, route, clientAuth)
	case httpMethodPatch:
		s.handleUploadPatch(w, r, route, clientAuth)
	case httpMethodPut:
		s.handleUploadPut(w, r, route, clientAuth)
	case httpMethodGet:
		s.handleUploadStatus(w, r, route, clientAuth)
	case httpMethodDelete:
		s.handleUploadCancel(w, r, route, clientAuth)
	default:
		writeOCIError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "不支持的上传方法")
	}
}

// acquireSession 获取并发额度与会话独占。
func (s *Server) acquireSession(ctx context.Context, id string) (*upload.Session, func(bool), error) {
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	release := func(finish bool) {
		<-s.sem
	}
	sess, err := s.sess.Acquire(id)
	if err != nil {
		release(false)
		return nil, nil, err
	}
	return sess, func(finish bool) {
		s.sess.Release(sess, finish)
		release(finish)
	}, nil
}

// authorizeSession 校验会话归属，避免跨用户接管。
func (s *Server) authorizeSession(sess *upload.Session, repo, subject string) error {
	if sess.Repo() != repo {
		return upload.ErrNotFound
	}
	if sess.AuthSubject() != subject {
		return errors.New("会话属于其他认证主体")
	}
	return nil
}

// subjectOf 返回当前请求的认证主体标识（仅用于会话绑定，不落日志）。
func (s *Server) subjectOf(r *http.Request) string {
	if s.cfg.Upstream.Auth.Mode == config.AuthModePassthrough {
		// 透传模式下用 Authorization 的哈希作为主体，避免保存明文凭证。
		authz := r.Header.Get("Authorization")
		if authz == "" {
			return "anonymous"
		}
		return upload.HashOf([]byte(authz))
	}
	if s.basic != nil {
		user, _, _ := r.BasicAuth()
		return "local:" + user
	}
	return "anonymous"
}

// handleUploadCreate 处理 POST /v2/<name>/blobs/uploads/。
func (s *Server) handleUploadCreate(w http.ResponseWriter, r *http.Request, route Route, clientAuth string) {
	ctx := r.Context()
	log := observability.Logger(ctx)

	hasDigest := r.URL.Query().Has("digest")
	hasMount := r.URL.Query().Has("mount")
	hasFrom := r.URL.Query().Has("from")

	// 参数校验
	var bodyDigest digest.Digest
	if hasDigest {
		d, err := digest.Parse(r.URL.Query().Get("digest"))
		if err != nil {
			writeOCIError(w, http.StatusBadRequest, "DIGEST_INVALID", "digest 非法")
			return
		}
		bodyDigest = d
	}
	if hasMount {
		if _, err := digest.Parse(r.URL.Query().Get("mount")); err != nil {
			writeOCIError(w, http.StatusBadRequest, "DIGEST_INVALID", "mount digest 非法")
			return
		}
		// from 是可选参数：缺少 from 或 from 非法时不能返回 400，
		// 应回退为普通上传会话（与上游行为一致）。
		if hasFrom && r.URL.Query().Get("from") != "" {
			if err := upload.ValidateRepo(r.URL.Query().Get("from")); err != nil {
				log.Warn("mount 的 from 仓库名非法，回退为普通会话", "from", r.URL.Query().Get("from"))
				s.createPlainSession(w, r, route, clientAuth)
				return
			}
			s.handleMount(w, r, route, clientAuth)
			return
		}
		s.createPlainSession(w, r, route, clientAuth)
		return
	}

	// 有 digest 的 POST 是单次上传（body 可为空，用于 0 字节 blob）。
	// 一律改为「建会话 + 分片 + 最终 PUT」，绝不把原 body 直接发往 CF。
	if hasDigest {
		s.handleSinglePost(w, r, route, clientAuth, bodyDigest)
		return
	}

	// 普通空 POST：原样请求上游。
	s.createPlainSession(w, r, route, clientAuth)
}

// cleanupTimeout 是「本地接管失败后取消上游会话」这类尽力清理的上限。
// 实际取值还要再受 request_timeout 约束（见 cleanupDeadline）。
const cleanupTimeout = 5 * time.Second

// cleanupDeadline 返回清理上游会话时应使用的短超时 context。
// 取 min(request_timeout, cleanupTimeout)：request_timeout 更小时没有理由等更久。
func (s *Server) cleanupDeadline(parent context.Context) (context.Context, context.CancelFunc) {
	d := cleanupTimeout
	if rt := s.cfg.Upload.RequestTimeout; rt > 0 && rt < d {
		d = rt
	}
	return context.WithTimeout(parent, d)
}

// createPlainSession 向上游创建普通上传会话，并映射为本地会话。
//
// 顺序很关键：先在本地预留名额，再向上游建会话。这样本地名额已满时根本不会触碰
// 上游，也不会在上游留下无人认领的会话；任何失败路径都必须释放预留。
func (s *Server) createPlainSession(w http.ResponseWriter, r *http.Request, route Route, clientAuth string) {
	ctx := r.Context()
	log := observability.Logger(ctx)
	token, err := s.upAuth.Apply(clientAuth)
	if err != nil {
		writeOCIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "上游凭证不可用")
		return
	}
	// 先预留本地名额：名额不足直接拒绝，完全不请求上游。
	sess, ok := s.reserveSession(w, route.Repo, s.subjectOf(r))
	if !ok {
		return
	}
	// 上游调用受 request_timeout 约束：从发出请求到收到响应头。
	callCtx, d := s.withUpstreamDeadline(ctx)
	defer d.done()

	req, err := s.client.NewRequest(callCtx, registry.Request{
		Method:        http.MethodPost,
		Path:          upload.BlobsUploadsPath(route.Repo),
		ContentLength: 0,
		Header:        http.Header{"Content-Type": {"application/octet-stream"}},
		Auth:          token,
		Kind:          registry.KindBlobUpload,
	})
	if err != nil {
		s.sess.Remove(sess.ID())
		writeOCIError(w, http.StatusBadGateway, "UPSTREAM_ERROR", "构造上游请求失败")
		return
	}
	resp, err := s.client.Do(req)
	// 响应头已收到（或已失败），此后响应体不再受超时约束。
	d.stop()
	if err != nil {
		s.sess.Remove(sess.ID())
		log.Warn("创建上游上传会话失败", "error", err.Error())
		s.writeUpstreamCallError(w, r, d, err, "UPSTREAM_UNAVAILABLE", "上游不可达")
		return
	}
	defer registry.CloseBody(resp)

	if resp.StatusCode != http.StatusAccepted {
		s.sess.Remove(sess.ID())
		s.relayUpstreamError(w, resp)
		return
	}
	chunkMin, ok := s.adoptUpstreamSession(w, ctx, sess, req.URL, resp, clientAuth)
	if !ok {
		return
	}
	writeUploadCreated(w, route.Repo, sess, chunkMin)
}

// reserveSession 先预留一个本地会话名额。失败时已写出 503，返回 ok=false。
func (s *Server) reserveSession(w http.ResponseWriter, repo, subject string) (*upload.Session, bool) {
	localID, err := upload.NewSessionID()
	if err != nil {
		writeOCIError(w, http.StatusInternalServerError, "INTERNAL", "生成会话 ID 失败")
		return nil, false
	}
	sess := upload.NewSession(localID, repo, subject)
	if err := s.sess.Reserve(sess); err != nil {
		writeOCIError(w, http.StatusServiceUnavailable, "TOO_BUSY", "上传会话数量已达上限")
		return nil, false
	}
	return sess, true
}

// adoptUpstreamSession 根据上游「创建上传会话」的 202 响应补全本地已预留的会话：
// 校验 Location 同源、应用 OCI-Chunk-Min-Length 约束、结束预留。出错时已写出错误响应，
// 并由本函数负责取消上游会话（尽力而为）与释放本地预留。
//
// sess 必须是通过 reserveSession/Reserve 得到的、已占用本地名额的会话。
// 第二个返回值是应原样转告客户端的 OCI-Chunk-Min-Length 响应头（无法解析时为空）。
//
// 普通创建与 mount 回退必须共用本函数，保证两条路径对上游约束的处理完全一致：
// 任一路径丢失最小分片要求，都会让代理按过小的分片发送而被严格上游拒绝。
func (s *Server) adoptUpstreamSession(w http.ResponseWriter, ctx context.Context, sess *upload.Session, base *url.URL, resp *http.Response, clientAuth string) (string, bool) {
	log := observability.Logger(ctx)
	fail := func(status int, code, msg string) (string, bool) {
		// 本地接管失败：上游会话已创建，尽力取消以免泄漏；失败只记日志。
		s.cancelUpstreamSession(ctx, sess, clientAuth)
		s.sess.Remove(sess.ID())
		writeOCIError(w, status, code, msg)
		return "", false
	}
	upLoc, err := s.client.Checker().Resolve(base, resp.Header.Get("Location"))
	if err != nil {
		// Location 不可信（外域）：无法据此取消上游会话，只能放弃。
		s.sess.Remove(sess.ID())
		log.Warn("上游 Location 未通过同源校验", "error", err.Error())
		writeOCIError(w, http.StatusBadGateway, "FOREIGN_LOCATION", "上游返回了非受信 Location")
		return "", false
	}
	sess.SetUpstream(upLoc.String(), resp.Header.Get("Docker-Upload-UUID"))
	chunkMin := strings.TrimSpace(resp.Header.Get("OCI-Chunk-Min-Length"))
	relayMin := ""
	if chunkMin != "" {
		n, perr := strconv.ParseInt(chunkMin, 10, 64)
		if perr == nil {
			// 代理无法满足的最小分片要求必须立即拒绝，不能等到分片被上游连续打回。
			if cerr := upload.CheckChunkMin(n, s.cfg.Upload.MaxRequestBytes); cerr != nil {
				return fail(http.StatusBadGateway, "CHUNK_CONSTRAINT", cerr.Error())
			}
			sess.SetChunkMin(n)
			relayMin = chunkMin
		} else {
			// 无法解析的约束不能转告客户端，也不能据此规划分片；按未公布处理。
			log.Warn("上游 OCI-Chunk-Min-Length 无法解析，已忽略", "raw_len", len(chunkMin))
		}
	}
	sess.MarkOpen()
	// 接管完成：结束预留，会话转为普通可获取状态。
	s.sess.Unreserve(sess)
	return relayMin, true
}

// cancelUpstreamSession 尽力取消一个已创建的上游会话（短超时内 DELETE）。
// 失败只记日志：清理失败绝不能影响返回给客户端的错误。
func (s *Server) cancelUpstreamSession(ctx context.Context, sess *upload.Session, clientAuth string) {
	s.cancelUpstreamURL(ctx, sess.Snapshot().UpstreamURL, clientAuth)
}

// cancelUpstreamURL 尽力取消位于 rawURL 的上游会话。
func (s *Server) cancelUpstreamURL(ctx context.Context, rawURL, clientAuth string) {
	loc, err := url.Parse(rawURL)
	if err != nil || loc == nil {
		return
	}
	cleanupCtx, cancel := s.cleanupDeadline(ctx)
	defer cancel()
	if err := s.up.Cancel(cleanupCtx, loc, clientAuth); err != nil {
		observability.Logger(ctx).Warn("取消上游会话失败", "error", err.Error())
	}
}

// writeUploadCreated 向客户端返回本地化的新上传会话。
func writeUploadCreated(w http.ResponseWriter, repo string, sess *upload.Session, chunkMin string) {
	h := w.Header()
	h.Set("Location", upload.JoinUploadPath(repo, sess.ID()))
	h.Set("Range", "0-0")
	h.Set("Docker-Upload-UUID", sess.ID())
	h.Set("Content-Length", "0")
	if chunkMin != "" {
		// 把上游的最小分片要求转告客户端，便于其规划后续 PATCH。
		h.Set("OCI-Chunk-Min-Length", chunkMin)
	}
	w.WriteHeader(http.StatusAccepted)
}

// handleMount 处理 blob mount。201 原样返回，202 回退则创建普通会话，
// 其余状态码按上游错误转告客户端（不把失败响应误当成回退会话）。
func (s *Server) handleMount(w http.ResponseWriter, r *http.Request, route Route, clientAuth string) {
	ctx := r.Context()
	resp, err := s.up.TryMount(ctx, route.Repo, clientAuth, r.URL.Query().Get("mount"), r.URL.Query().Get("from"))
	if err != nil {
		// TryMount 只在真正的调用失败（网络/认证等）时返回 error；上游非 2xx 响应
		// 是正常返回值，不能误判为错误。
		s.writeStreamError(w, err)
		return
	}
	defer registry.CloseBody(resp)
	if resp.StatusCode == http.StatusCreated {
		copyHeaders(w.Header(), resp.Header, nil)
		if err := s.rewriteLocationHeader(resp.Request.URL, w.Header()); err != nil {
			writeOCIError(w, http.StatusBadGateway, "FOREIGN_LOCATION", "上游返回了非受信 Location")
			return
		}
		w.WriteHeader(http.StatusCreated)
		return
	}
	if resp.StatusCode != http.StatusAccepted {
		s.relayUpstreamError(w, resp)
		return
	}
	// mount 未命中：回退为普通上传会话，约束处理与普通创建完全一致。
	// mount 请求本身必须先发出才能知道是 201 命中还是 202 回退，因此只能在拿到 202
	// 之后预留本地名额；预留失败时必须取消刚创建的上游会话，避免泄漏。
	sess, ok := s.reserveSession(w, route.Repo, s.subjectOf(r))
	if !ok {
		// 预留失败：尽力取消刚创建的上游会话（Location 不可信时无法取消，只能放弃）。
		if upLoc, rerr := s.client.Checker().Resolve(resp.Request.URL, resp.Header.Get("Location")); rerr == nil {
			s.cancelUpstreamURL(ctx, upLoc.String(), clientAuth)
		}
		return
	}
	chunkMin, ok := s.adoptUpstreamSession(w, ctx, sess, resp.Request.URL, resp, clientAuth)
	if !ok {
		return
	}
	writeUploadCreated(w, route.Repo, sess, chunkMin)
}

// handleSinglePost 把带 digest 与 body 的 POST 转换为分片会话流程。
func (s *Server) handleSinglePost(w http.ResponseWriter, r *http.Request, route Route, clientAuth string, d digest.Digest) {
	ctx := r.Context()
	log := observability.Logger(ctx)

	// 并发额度必须在分配任何分片缓冲之前获取，保证内存上界为
	// max_concurrent × chunk_bytes。
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return
	}

	// 先尝试 HEAD 去重：blob 已存在时无需上传。
	exists, err := s.up.BlobExists(ctx, route.Repo, d, clientAuth)
	if err != nil {
		var ue *upload.UpstreamError
		if errors.As(err, &ue) && ue.Kind == upload.ErrKindAuth {
			s.writeStreamError(w, err)
			return
		}
	} else if exists {
		w.Header().Set("Location", "/v2/"+route.Repo+"/blobs/"+d.String())
		w.Header().Set("Docker-Content-Digest", d.String())
		w.WriteHeader(http.StatusCreated)
		return
	}

	// 先预留本地名额：名额不足时根本不向创建上游会话（HEAD 去重已在上方完成）。
	sess, ok := s.reserveSession(w, route.Repo, s.subjectOf(r))
	if !ok {
		return
	}
	start, err := s.up.StartUpload(ctx, route.Repo, clientAuth)
	if err != nil {
		s.sess.Remove(sess.ID())
		log.Warn("创建上游上传会话失败", "error", err.Error())
		// 认证错误必须把上游质询转告客户端；网络错误仍是 502。
		s.writeStreamError(w, err)
		return
	}
	// 上游公布了代理无法满足的最小分片要求：明确失败并取消上游会话。
	if cerr := upload.CheckChunkMin(start.ChunkMin, s.cfg.Upload.MaxRequestBytes); cerr != nil {
		s.cancelUpstreamURL(ctx, start.Location.String(), clientAuth)
		s.sess.Remove(sess.ID())
		writeOCIError(w, http.StatusBadGateway, "CHUNK_CONSTRAINT", cerr.Error())
		return
	}
	sess.SetHashAlg(d.Algorithm)
	sess.SetDigest(d)
	sess.SetUpstream(start.Location.String(), start.UUID)
	sess.SetChunkMin(start.ChunkMin)
	sess.MarkOpen()

	// 该请求立即完成整个上传：不对外暴露会话 ID，直接返回最终状态。
	finish := true
	defer s.sess.Release(sess, finish)

	// 客户端 body 可以远大于 max_request_bytes：它会被切分为受控分片，
	// 内存占用只与 chunk_bytes 和并发数相关。
	// 单次 POST 的请求体就是整个 Blob：Final 让请求尾部按 Blob 末块处理。
	_, err = s.str.Run(ctx, sess, upload.StreamOptions{
		Repo:          route.Repo,
		ClientAuth:    clientAuth,
		Location:      start.Location,
		Body:          r.Body,
		ContentLength: r.ContentLength,
		BlobHash:      d,
		Final:         true,
	})
	if err != nil {
		s.writeStreamError(w, err)
		return
	}
	// 单次 POST 的 body 就是完整流：允许代理附加 digest 校验。
	sess.MarkFullStream()
	if ok, verifiable := sess.VerifyDigest(d); verifiable && !ok {
		sess.SetState(upload.StateFailed, "digest 校验失败")
		writeOCIError(w, http.StatusBadRequest, "DIGEST_INVALID", "上传内容与 digest 不匹配")
		return
	}
	if err := s.str.Finalize(ctx, sess, route.Repo, clientAuth, d); err != nil {
		s.writeStreamError(w, err)
		return
	}
	w.Header().Set("Location", "/v2/"+route.Repo+"/blobs/"+d.String())
	w.Header().Set("Docker-Content-Digest", d.String())
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
}

// handleUploadPatch 处理 PATCH：拆分为顺序上游分片。
func (s *Server) handleUploadPatch(w http.ResponseWriter, r *http.Request, route Route, clientAuth string) {
	ctx := r.Context()
	sess, done, err := s.acquireSession(ctx, route.UploadID)
	if err != nil {
		s.writeSessionError(w, err)
		return
	}
	defer done(false)

	if err := s.authorizeSession(sess, route.Repo, s.subjectOf(r)); err != nil {
		writeOCIError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "上传会话不存在")
		return
	}
	snap := sess.Snapshot()
	// 客户端可见的进度包含暂存尾部：客户端据此续传或声明 Content-Range。
	declared, err := checkClientOffset(r, sess.ClientOffset())
	if err != nil {
		writeOCIError(w, http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID", err.Error())
		return
	}
	body, contentLength, err := uploadBody(r, declared)
	if err != nil {
		// 声明长度与请求体不一致属于可恢复的客户端错误，会话保留，且不触碰上游。
		writeOCIError(w, http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID", err.Error())
		return
	}
	loc, _ := url.Parse(snap.UpstreamURL)
	// PATCH 不结束整个 Blob：其尾部若不足上游最小分片，由 Run 暂存到下一次请求。
	_, err = s.str.Run(ctx, sess, upload.StreamOptions{
		Repo:          route.Repo,
		ClientAuth:    clientAuth,
		Location:      loc,
		Body:          body,
		ContentLength: contentLength,
		Final:         false,
	})
	if err != nil {
		s.writeStreamError(w, err)
		return
	}
	resp := sess.Snapshot()
	writeUploadAccepted(w, route.Repo, resp)
}

// handleUploadPut 处理最终 PUT（body 可为空）。
//
// 只有真正完成上传才会移除会话：归属校验失败、偏移冲突、上游暂时不可用或客户端
// 请求体截断时，会话必须原样保留，原持有者仍可查询进度后继续。
func (s *Server) handleUploadPut(w http.ResponseWriter, r *http.Request, route Route, clientAuth string) {
	ctx := r.Context()
	d, err := digest.Parse(r.URL.Query().Get("digest"))
	if err != nil {
		writeOCIError(w, http.StatusBadRequest, "DIGEST_INVALID", "digest 缺失或非法")
		return
	}
	sess, done, err := s.acquireSession(ctx, route.UploadID)
	if err != nil {
		s.writeSessionError(w, err)
		return
	}
	// finish=false：成功路径会把会话置为 COMPLETE（终止态），Release 据此移除；
	// 其余失败路径不得顺带删除仍然可用的会话。
	defer done(false)

	if err := s.authorizeSession(sess, route.Repo, s.subjectOf(r)); err != nil {
		writeOCIError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "上传会话不存在")
		return
	}
	snap := sess.Snapshot()
	declared, err := checkClientOffset(r, sess.ClientOffset())
	if err != nil {
		writeOCIError(w, http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID", err.Error())
		return
	}
	body, contentLength, err := uploadBody(r, declared)
	if err != nil {
		// 声明长度与请求体不一致属于可恢复的客户端错误，会话保留，且不触碰上游。
		writeOCIError(w, http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID", err.Error())
		return
	}
	sess.SetDigest(d)

	loc, _ := url.Parse(snap.UpstreamURL)
	// 即使请求体为空也必须执行：上一次 PATCH 可能留下不足上游最小分片的暂存尾部，
	// 需要在这里作为整个 Blob 的末块发出。
	if _, err := s.str.Run(ctx, sess, upload.StreamOptions{
		Repo:          route.Repo,
		ClientAuth:    clientAuth,
		Location:      loc,
		Body:          body,
		ContentLength: contentLength,
		Final:         true,
	}); err != nil {
		s.writeStreamError(w, err)
		return
	}
	// 完整流可观察时附加 SHA256 校验；恢复会话时不可假装拥有之前字节的哈希。
	if ok, verifiable := sess.VerifyDigest(d); verifiable && !ok {
		sess.SetState(upload.StateFailed, "digest 校验失败")
		writeOCIError(w, http.StatusBadRequest, "DIGEST_INVALID", "上传内容与 digest 不匹配")
		return
	}
	if err := s.str.Finalize(ctx, sess, route.Repo, clientAuth, d); err != nil {
		s.writeStreamError(w, err)
		return
	}
	w.Header().Set("Location", "/v2/"+route.Repo+"/blobs/"+d.String())
	w.Header().Set("Docker-Content-Digest", d.String())
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
}

// handleUploadStatus 查询真实上传进度。
func (s *Server) handleUploadStatus(w http.ResponseWriter, r *http.Request, route Route, clientAuth string) {
	ctx := r.Context()
	sess, done, err := s.acquireSession(ctx, route.UploadID)
	if err != nil {
		s.writeSessionError(w, err)
		return
	}
	defer done(false)
	if err := s.authorizeSession(sess, route.Repo, s.subjectOf(r)); err != nil {
		writeOCIError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "上传会话不存在")
		return
	}
	snap := sess.Snapshot()
	loc, _ := url.Parse(snap.UpstreamURL)
	status, err := s.up.QueryStatus(ctx, loc, clientAuth)
	if err != nil {
		s.writeStreamError(w, err)
		return
	}
	if status.Location != nil {
		sess.SetUpstream(status.Location.String(), status.UUID)
	}
	// 上游进度与本地记录矛盾时必须让会话失败并明确报错：继续返回旧 Range 会把
	// 客户端引导到错误的位置续传，最终得到损坏的上传。
	if err := sess.ApplyUpstreamStatus(status.Confirmed, status.Ambiguous); err != nil {
		sess.SetState(upload.StateFailed, "上游进度与本地记录冲突")
		s.writeStreamError(w, &upload.UpstreamError{
			Kind:    upload.ErrKindRange,
			Status:  http.StatusRequestedRangeNotSatisfiable,
			Message: "上传进度冲突",
			Cause:   err,
		})
		return
	}
	cur := sess.Snapshot()
	h := w.Header()
	h.Set("Location", upload.JoinUploadPath(route.Repo, cur.ID))
	// 公布给客户端的进度包含暂存尾部：客户端无需重发代理已经接收的数据。
	h.Set("Range", upload.FormatClientRange(cur.Confirmed+cur.Pending))
	h.Set("Docker-Upload-UUID", cur.ID)
	h.Set("Content-Length", "0")
	w.WriteHeader(http.StatusNoContent)
}

// handleUploadCancel 取消上传会话。只有取消真正生效（会话进入 CANCELLED）才移除会话；
// 归属校验失败或上游暂时不可用时，会话必须原样保留。
func (s *Server) handleUploadCancel(w http.ResponseWriter, r *http.Request, route Route, clientAuth string) {
	ctx := r.Context()
	sess, done, err := s.acquireSession(ctx, route.UploadID)
	if err != nil {
		s.writeSessionError(w, err)
		return
	}
	defer done(false)
	if err := s.authorizeSession(sess, route.Repo, s.subjectOf(r)); err != nil {
		writeOCIError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "上传会话不存在")
		return
	}
	snap := sess.Snapshot()
	loc, _ := url.Parse(snap.UpstreamURL)
	if err := s.up.Cancel(ctx, loc, clientAuth); err != nil {
		var ue *upload.UpstreamError
		if errors.As(err, &ue) && ue.Status == http.StatusNotFound {
			sess.SetState(upload.StateCancelled, "")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		s.writeStreamError(w, err)
		return
	}
	sess.SetState(upload.StateCancelled, "")
	w.WriteHeader(http.StatusNoContent)
}

// checkClientOffset 校验客户端是否尝试从错误偏移继续，并返回声明的区间长度。
//
// 客户端可能不发送 Content-Range（BuildKit 常用流式 POST/PUT），此时按顺序追加即可，
// 返回 -1 表示「未声明长度」。
func checkClientOffset(r *http.Request, confirmed int64) (int64, error) {
	cr := strings.TrimSpace(r.Header.Get("Content-Range"))
	if cr == "" {
		return -1, nil
	}
	rng, err := digest.ParseContentRange(cr)
	if err != nil {
		return -1, err
	}
	if rng.Start != confirmed {
		return -1, fmt.Errorf("%w: 客户端 start=%d，会话 confirmed=%d", upload.ErrOffsetMismatch, rng.Start, confirmed)
	}
	return rng.Len(), nil
}

// uploadBody 返回应交给流式层的请求体与其长度，保证「声明长度」就是实际发送长度。
//
// 声明了 Content-Range（declared >= 0）时：
//   - 已知请求体长度必须与声明区间长度一致，否则立刻拒绝（客户端错误）；
//   - 未知长度（chunked）以声明长度为准：用 LimitReader 截断多余部分，并把声明长度
//     交给流式层，使「实际字节少于声明」被判为请求体截断。
//
// declared < 0 表示未声明长度，原样返回请求体与 r.ContentLength。
func uploadBody(r *http.Request, declared int64) (io.Reader, int64, error) {
	if declared < 0 {
		return r.Body, r.ContentLength, nil
	}
	if r.ContentLength >= 0 {
		if r.ContentLength != declared {
			return nil, -1, fmt.Errorf("%w: 声明 %d 字节，请求体实际 %d 字节",
				upload.ErrOffsetMismatch, declared, r.ContentLength)
		}
		return r.Body, declared, nil
	}
	// 未知长度：只读取声明长度内的字节，多余部分忽略。
	return io.LimitReader(r.Body, declared), declared, nil
}

func writeUploadAccepted(w http.ResponseWriter, repo string, cur upload.Snapshot) {
	h := w.Header()
	h.Set("Location", upload.JoinUploadPath(repo, cur.ID))
	// 客户端可见的进度包含暂存尾部（代理已接收、将在后续请求中发送）。
	h.Set("Range", upload.FormatClientRange(cur.Confirmed+cur.Pending))
	h.Set("Docker-Upload-UUID", cur.ID)
	h.Set("Content-Length", "0")
	if cur.ChunkMin > 0 {
		// 上游可能在 PATCH 响应中才公布最小分片要求：转告客户端，避免其后续
		// 发送过小的非末块而被上游拒绝。
		h.Set("OCI-Chunk-Min-Length", strconv.FormatInt(cur.ChunkMin, 10))
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) writeSessionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, upload.ErrNotFound), errors.Is(err, upload.ErrExpired), errors.Is(err, upload.ErrClosed):
		writeOCIError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "上传会话不存在或已过期")
	case errors.Is(err, upload.ErrConflict):
		writeOCIError(w, http.StatusConflict, "BLOB_UPLOAD_INVALID", "上传会话正在处理其他请求")
	case errors.Is(err, context.Canceled):
		// 客户端已断开，无法写响应。
	case errors.Is(err, context.DeadlineExceeded):
		writeOCIError(w, http.StatusGatewayTimeout, "TIMEOUT", "请求超时")
	default:
		writeOCIError(w, http.StatusInternalServerError, "INTERNAL", "内部错误")
	}
}

func (s *Server) writeStreamError(w http.ResponseWriter, err error) {
	var ue *upload.UpstreamError
	if errors.As(err, &ue) {
		switch {
		case ue.Kind == upload.ErrKindAuth:
			if ue.Status == http.StatusForbidden {
				// 凭证有效但没有权限：返回 401 只会让客户端无谓地反复重试认证。
				writeOCIError(w, http.StatusForbidden, "DENIED", "上游拒绝访问")
				return
			}
			code := "UNAUTHORIZED"
			msg := "上游认证失败"
			if ue.Code != "" {
				code = ue.Code
			}
			if ue.Code == "UNSUPPORTED_AUTH_SCHEME" {
				// Bearer 质询一律不透传：1.0 不支持该模式。
				writeOCIError(w, http.StatusUnauthorized, code, ue.Message)
				return
			}
			// 把可转告客户端的 Basic 质询原样带出；上游没给质询时退回本地认证的质询。
			if ue.Challenge != "" {
				w.Header().Set("WWW-Authenticate", ue.Challenge)
			} else if s.basic != nil {
				s.basic.Challenge(w)
			}
			writeOCIError(w, http.StatusUnauthorized, code, msg)
			return
		case ue.Kind == upload.ErrKindTooLarge:
			writeOCIError(w, http.StatusRequestEntityTooLarge, "TOO_LARGE", "上游拒绝过大的请求")
			return
		case ue.Kind == upload.ErrKindForeign:
			writeOCIError(w, http.StatusBadGateway, "FOREIGN_LOCATION", "上游返回了非受信 Location")
			return
		case ue.Status == http.StatusRequestedRangeNotSatisfiable:
			writeOCIError(w, http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID", "上传进度冲突")
			return
		case ue.Status == http.StatusNotFound:
			writeOCIError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "上游上传会话不存在")
			return
		}
	}
	if errors.Is(err, upload.ErrChunkTooSmall) {
		writeOCIError(w, http.StatusBadGateway, "CHUNK_CONSTRAINT", err.Error())
		return
	}
	if errors.Is(err, upload.ErrClientBodyTruncated) {
		// 客户端请求体截断属于客户端错误（不是上游故障）。尽力写出 400：客户端若只是
		// 关闭了写方向仍能读到；若已彻底断开，写入失败也不会有副作用。
		writeOCIError(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "请求体不完整，未确认的数据不会被转发")
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	if errors.Is(err, context.DeadlineExceeded) {
		writeOCIError(w, http.StatusGatewayTimeout, "TIMEOUT", "请求超时")
		return
	}
	writeOCIError(w, http.StatusBadGateway, "UPSTREAM_ERROR", "上游请求失败")
}
