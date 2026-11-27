package upload

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/liushidai/ocichunk/internal/auth"
	"github.com/liushidai/ocichunk/internal/config"
	"github.com/liushidai/ocichunk/internal/digest"
	"github.com/liushidai/ocichunk/internal/registry"
)

// ErrorKind 是上游错误的分类，用于决定是否重试。
type ErrorKind string

const (
	// ErrKindAuth 认证失败：不重试。
	ErrKindAuth ErrorKind = "auth"
	// ErrKindTooLarge 请求过大：不重试。
	ErrKindTooLarge ErrorKind = "too-large"
	// ErrKindRange 偏移冲突：必须先查询状态。
	ErrKindRange ErrorKind = "range"
	// ErrKindTransient 可重试的瞬时错误。
	ErrKindTransient ErrorKind = "transient"
	// ErrKindFatal 不可恢复错误。
	ErrKindFatal ErrorKind = "fatal"
	// ErrKindForeign Location 指向外域。
	ErrKindForeign ErrorKind = "foreign-location"
)

// UpstreamError 是带分类的上游错误，Message 已脱敏。
type UpstreamError struct {
	Kind       ErrorKind
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration
	// Challenge 是上游 401 响应里可以原样转告客户端的认证质询（仅 Basic）。
	// 代理用它让客户端发起正确的认证流程；Bearer 质询一律不透传（1.0 不支持）。
	Challenge string
	Cause     error
}

func (e *UpstreamError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("上游返回 %d (%s): %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("上游错误 (%s): %s", e.Kind, e.Message)
}

// Unwrap 支持 errors.Is/As。
func (e *UpstreamError) Unwrap() error { return e.Cause }

// Upstream 封装符合 OCI 分布规范的上游调用。
type Upstream struct {
	client *registry.Client
	auth   *auth.Upstream
	cfg    config.UploadConfig
	now    func() time.Time
	sleep  func(context.Context, time.Duration) error
	// onPatch 用于记录上游实际收到的分片长度（验收要求“记录上游每请求实际长度”）。
	onPatch func(sent int64, start, confirmed int64)
}

// SetPatchObserver 注册分片观测回调。
func (u *Upstream) SetPatchObserver(f func(sent int64, start, confirmed int64)) {
	u.onPatch = f
}

// NewUpstream 创建上游操作器。
func NewUpstream(client *registry.Client, upAuth *auth.Upstream, cfg config.UploadConfig) *Upstream {
	return &Upstream{
		client: client,
		auth:   upAuth,
		cfg:    cfg,
		now:    time.Now,
		sleep:  SleepCtx,
	}
}

// SleepCtx 是可取消的休眠。
func SleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// UploadStart 描述上游创建的上传会话。
type UploadStart struct {
	Location *url.URL
	UUID     string
	ChunkMin int64
	// Mounted 表示 blob mount 直接命中（201）。
	Mounted bool
}

// StartUpload 在 upstream 创建普通上传会话（无 body、无 digest）。
func (u *Upstream) StartUpload(ctx context.Context, repo, clientAuth string) (UploadStart, error) {
	token, err := u.auth.Apply(clientAuth)
	if err != nil {
		return UploadStart{}, &UpstreamError{Kind: ErrKindAuth, Message: "上游凭证不可用", Cause: err}
	}
	req, err := u.client.NewRequest(ctx, registry.Request{
		Method:        http.MethodPost,
		Path:          BlobsUploadsPath(repo),
		Header:        http.Header{"Content-Type": {"application/octet-stream"}},
		ContentLength: 0,
		Auth:          token,
		Kind:          registry.KindBlobUpload,
	})
	if err != nil {
		return UploadStart{}, &UpstreamError{Kind: ErrKindFatal, Message: "构造上游创建请求失败", Cause: err}
	}
	resp, err := u.do(ctx, req)
	if err != nil {
		return UploadStart{}, err
	}
	defer registry.CloseBody(resp)

	if resp.StatusCode == http.StatusCreated {
		loc, err := u.resolveLocation(req.URL, resp.Header.Get("Location"))
		if err != nil {
			return UploadStart{}, err
		}
		return UploadStart{Location: loc, Mounted: true, UUID: resp.Header.Get("Docker-Upload-UUID")}, nil
	}
	if resp.StatusCode != http.StatusAccepted {
		return UploadStart{}, classifyResponse(resp, u.cfg.RequestTimeout)
	}
	loc, err := u.resolveLocation(req.URL, resp.Header.Get("Location"))
	if err != nil {
		return UploadStart{}, err
	}
	minLen, _ := strconv.ParseInt(strings.TrimSpace(resp.Header.Get("OCI-Chunk-Min-Length")), 10, 64)
	return UploadStart{
		Location: loc,
		UUID:     resp.Header.Get("Docker-Upload-UUID"),
		ChunkMin: minLen,
	}, nil
}

// TryMount 尝试 blob mount。返回的 http.Response 未关闭，调用方负责关闭；
// 若返回 (nil, nil) 表示上游不支持或拒绝 mount，应回退到普通上传。
func (u *Upstream) TryMount(ctx context.Context, repo, clientAuth, blobDigest, fromRepo string) (*http.Response, error) {
	token, err := u.auth.Apply(clientAuth)
	if err != nil {
		return nil, &UpstreamError{Kind: ErrKindAuth, Message: "上游凭证不可用", Cause: err}
	}
	q := url.Values{}
	q.Set("mount", blobDigest)
	q.Set("from", fromRepo)
	req, err := u.client.NewRequest(ctx, registry.Request{
		Method:        http.MethodPost,
		Path:          BlobsUploadsPath(repo),
		RawQuery:      q.Encode(),
		ContentLength: 0,
		Auth:          token,
		Kind:          registry.KindBlobUpload,
	})
	if err != nil {
		return nil, &UpstreamError{Kind: ErrKindFatal, Message: "构造 mount 请求失败", Cause: err}
	}
	resp, err := u.doRaw(ctx, req)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// PatchResult 是一次分片上传的结果。
type PatchResult struct {
	Location  *url.URL
	Confirmed int64
	UUID      string
	ChunkMin  int64
}

// Patch 发送单个分片。data 长度必须大于 0。
// 返回 confirmed 为上游确认的累计偏移。
func (u *Upstream) Patch(ctx context.Context, loc *url.URL, clientAuth string, start int64, data []byte) (PatchResult, error) {
	if len(data) == 0 {
		return PatchResult{Location: loc, Confirmed: start}, nil
	}
	if loc == nil {
		// 防御：缺少上游 Location 时不能构造请求（空指针会直接 panic）。
		return PatchResult{Confirmed: start}, &UpstreamError{Kind: ErrKindFatal, Message: "缺少上游上传 Location"}
	}
	token, err := u.auth.Apply(clientAuth)
	if err != nil {
		return PatchResult{}, &UpstreamError{Kind: ErrKindAuth, Message: "上游凭证不可用", Cause: err}
	}
	path, rawQuery := registry.PathAndQuery(loc)
	req, err := u.client.NewRequest(ctx, registry.Request{
		Method:   http.MethodPatch,
		Path:     path,
		RawQuery: rawQuery,
		Header: http.Header{
			"Content-Type":  {"application/octet-stream"},
			"Content-Range": {FormatRange(start, int64(len(data)))},
		},
		Body:          bytes.NewReader(data),
		ContentLength: int64(len(data)),
		Auth:          token,
		Kind:          registry.KindBlobUpload,
	})
	if err != nil {
		return PatchResult{}, &UpstreamError{Kind: ErrKindFatal, Message: "构造分片请求失败", Cause: err}
	}
	resp, err := u.do(ctx, req)
	if err != nil {
		return PatchResult{Location: loc, Confirmed: start}, err
	}
	defer registry.CloseBody(resp)

	if resp.StatusCode != http.StatusAccepted {
		return PatchResult{Location: loc, Confirmed: start}, classifyResponse(resp, u.cfg.RequestTimeout)
	}
	confirmed, ambiguous, err := ParseUpstreamRange(resp.Header.Get("Range"), start, int64(len(data)))
	if err != nil {
		return PatchResult{Location: loc, Confirmed: start, UUID: resp.Header.Get("Docker-Upload-UUID")},
			&UpstreamError{Kind: ErrKindRange, Status: resp.StatusCode, Message: "上游 Range 响应不可信", Cause: err}
	}
	newLoc := loc
	if l := resp.Header.Get("Location"); l != "" {
		if resolved, lerr := u.resolveLocation(req.URL, l); lerr == nil {
			newLoc = resolved
		}
	}
	if ambiguous {
		return PatchResult{Location: newLoc, Confirmed: confirmed, UUID: resp.Header.Get("Docker-Upload-UUID")},
			&UpstreamError{Kind: ErrKindRange, Status: resp.StatusCode, Message: "上游 Range 响应存在歧义"}
	}
	if confirmed < start {
		return PatchResult{Location: newLoc, Confirmed: start},
			&UpstreamError{Kind: ErrKindRange, Message: "上游确认偏移回退"}
	}
	minLen, _ := strconv.ParseInt(strings.TrimSpace(resp.Header.Get("OCI-Chunk-Min-Length")), 10, 64)
	if u.onPatch != nil {
		u.onPatch(int64(len(data)), start, confirmed)
	}
	return PatchResult{
		Location:  newLoc,
		Confirmed: confirmed,
		UUID:      resp.Header.Get("Docker-Upload-UUID"),
		ChunkMin:  minLen,
	}, nil
}

// StatusResult 是上传进度查询结果。
type StatusResult struct {
	Location  *url.URL
	Confirmed int64
	Ambiguous bool
	UUID      string
}

// QueryStatus 查询上游真实上传偏移（GET <upload-location>）。
func (u *Upstream) QueryStatus(ctx context.Context, loc *url.URL, clientAuth string) (StatusResult, error) {
	if loc == nil {
		return StatusResult{}, &UpstreamError{Kind: ErrKindFatal, Message: "缺少上游上传 Location"}
	}
	token, err := u.auth.Apply(clientAuth)
	if err != nil {
		return StatusResult{}, &UpstreamError{Kind: ErrKindAuth, Message: "上游凭证不可用", Cause: err}
	}
	path, rawQuery := registry.PathAndQuery(loc)
	req, err := u.client.NewRequest(ctx, registry.Request{
		Method:   http.MethodGet,
		Path:     path,
		RawQuery: rawQuery,
		Auth:     token,
		Kind:     registry.KindBlobUpload,
	})
	if err != nil {
		return StatusResult{}, &UpstreamError{Kind: ErrKindFatal, Message: "构造状态查询失败", Cause: err}
	}
	resp, err := u.do(ctx, req)
	if err != nil {
		return StatusResult{}, err
	}
	defer registry.CloseBody(resp)
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound {
			return StatusResult{}, &UpstreamError{Kind: ErrKindFatal, Status: resp.StatusCode, Code: "BLOB_UPLOAD_UNKNOWN", Message: "上游上传会话不存在"}
		}
		return StatusResult{}, classifyResponse(resp, u.cfg.RequestTimeout)
	}
	confirmed, ambiguous, location, err := ParseUploadStatus(resp)
	if err != nil {
		return StatusResult{}, &UpstreamError{Kind: ErrKindRange, Message: "上游状态响应不可解析", Cause: err}
	}
	res := StatusResult{Location: loc, Confirmed: confirmed, Ambiguous: ambiguous, UUID: resp.Header.Get("Docker-Upload-UUID")}
	if location != "" {
		if resolved, lerr := u.resolveLocation(req.URL, location); lerr == nil {
			res.Location = resolved
		}
	}
	return res, nil
}

// Finalize 用空 body + digest 关闭上传会话。
func (u *Upstream) Finalize(ctx context.Context, loc *url.URL, clientAuth, blobDigest string) (*url.URL, error) {
	token, err := u.auth.Apply(clientAuth)
	if err != nil {
		return nil, &UpstreamError{Kind: ErrKindAuth, Message: "上游凭证不可用", Cause: err}
	}
	path, rawQuery := registry.PathAndQuery(loc)
	req, err := u.client.NewRequest(ctx, registry.Request{
		Method:        http.MethodPut,
		Path:          path,
		RawQuery:      registry.WithDigest(rawQuery, blobDigest),
		Header:        http.Header{"Content-Type": {"application/octet-stream"}},
		ContentLength: 0,
		Auth:          token,
		Kind:          registry.KindBlobUpload,
	})
	if err != nil {
		return nil, &UpstreamError{Kind: ErrKindFatal, Message: "构造最终 PUT 失败", Cause: err}
	}
	resp, err := u.do(ctx, req)
	if err != nil {
		return nil, err
	}
	defer registry.CloseBody(resp)
	if resp.StatusCode != http.StatusCreated {
		return nil, classifyResponse(resp, u.cfg.RequestTimeout)
	}
	if l := resp.Header.Get("Location"); l != "" {
		if resolved, lerr := u.resolveLocation(req.URL, l); lerr == nil {
			return resolved, nil
		}
	}
	return nil, nil
}

// BlobExists 通过 HEAD 判断 blob 是否已存在于上游。
func (u *Upstream) BlobExists(ctx context.Context, repo string, d digest.Digest, clientAuth string) (bool, error) {
	token, err := u.auth.Apply(clientAuth)
	if err != nil {
		return false, &UpstreamError{Kind: ErrKindAuth, Message: "上游凭证不可用", Cause: err}
	}
	req, err := u.client.NewRequest(ctx, registry.Request{
		Method: http.MethodHead,
		Path:   BlobPath(repo, d),
		Auth:   token,
		Kind:   registry.KindBlobHead,
	})
	if err != nil {
		return false, &UpstreamError{Kind: ErrKindFatal, Message: "构造 HEAD 请求失败", Cause: err}
	}
	resp, err := u.do(ctx, req)
	if err != nil {
		return false, err
	}
	defer registry.CloseBody(resp)
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, classifyResponse(resp, u.cfg.RequestTimeout)
	}
}

// Cancel 取消上游上传会话。
func (u *Upstream) Cancel(ctx context.Context, loc *url.URL, clientAuth string) error {
	token, err := u.auth.Apply(clientAuth)
	if err != nil {
		return &UpstreamError{Kind: ErrKindAuth, Message: "上游凭证不可用", Cause: err}
	}
	path, rawQuery := registry.PathAndQuery(loc)
	req, err := u.client.NewRequest(ctx, registry.Request{
		Method:   http.MethodDelete,
		Path:     path,
		RawQuery: rawQuery,
		Auth:     token,
		Kind:     registry.KindBlobUpload,
	})
	if err != nil {
		return &UpstreamError{Kind: ErrKindFatal, Message: "构造取消请求失败", Cause: err}
	}
	resp, err := u.do(ctx, req)
	if err != nil {
		return err
	}
	defer registry.CloseBody(resp)
	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusAccepted, http.StatusNotFound:
		return nil
	default:
		return classifyResponse(resp, u.cfg.RequestTimeout)
	}
}

// do 执行带单次超时的上游请求；resp.Body 归调用方关闭。
func (u *Upstream) do(ctx context.Context, req *http.Request) (*http.Response, error) {
	return u.doRaw(ctx, req)
}

func (u *Upstream) doRaw(ctx context.Context, req *http.Request) (*http.Response, error) {
	attemptCtx := ctx
	var cancel context.CancelFunc
	if u.cfg.RequestTimeout > 0 {
		attemptCtx, cancel = context.WithTimeout(ctx, u.cfg.RequestTimeout)
	}
	resp, err := u.client.Do(req.WithContext(attemptCtx))
	if err != nil {
		if cancel != nil {
			// 响应体仍可能需要读取；交给调用方关闭时再取消。
			if resp != nil && resp.Body != nil {
				resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
				return resp, nil
			}
			cancel()
		}
		return nil, &UpstreamError{Kind: ErrKindTransient, Message: "上游请求失败（网络或超时）", Cause: err}
	}
	if cancel != nil {
		resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
	}
	return resp, nil
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

func (u *Upstream) resolveLocation(base *url.URL, location string) (*url.URL, error) {
	resolved, err := u.client.Checker().Resolve(base, location)
	if err != nil {
		return nil, &UpstreamError{Kind: ErrKindForeign, Message: "上游 Location 未通过同源校验", Cause: err}
	}
	return resolved, nil
}

// classifyResponse 把非成功响应映射为 UpstreamError，错误体脱敏截断。
func classifyResponse(resp *http.Response, timeout time.Duration) *UpstreamError {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	msg := SanitizeMessage(string(body))
	e := &UpstreamError{Status: resp.StatusCode, Message: msg}

	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		e.Kind = ErrKindAuth
		e.Code = "UNAUTHORIZED"
		// 只保留 Basic 质询：客户端据此发起 Basic 认证。Bearer 质询不透传。
		var challenges []string
		for _, v := range resp.Header.Values("WWW-Authenticate") {
			if v != "" && !strings.Contains(strings.ToLower(v), "bearer") {
				challenges = append(challenges, v)
			}
		}
		e.Challenge = strings.Join(challenges, ", ")
		if bearerChallenge(resp.Header) {
			e.Message = "上游要求 Bearer 认证，ocichunk 1.0 不支持该模式"
			e.Code = "UNSUPPORTED_AUTH_SCHEME"
		}
	case resp.StatusCode == http.StatusRequestEntityTooLarge:
		e.Kind = ErrKindTooLarge
		e.Code = "TOO_LARGE"
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable:
		e.Kind = ErrKindRange
		e.Code = "BLOB_UPLOAD_INVALID"
	case resp.StatusCode == http.StatusTooManyRequests:
		e.Kind = ErrKindTransient
		e.Code = "TOO_MANY_REQUESTS"
		e.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), timeout)
	case resp.StatusCode >= 500:
		e.Kind = ErrKindTransient
		e.Code = "UPSTREAM_" + strconv.Itoa(resp.StatusCode)
	case resp.StatusCode == http.StatusNotFound:
		e.Kind = ErrKindFatal
		e.Code = "NOT_FOUND"
	default:
		e.Kind = ErrKindFatal
		e.Code = "UPSTREAM_" + strconv.Itoa(resp.StatusCode)
	}
	return e
}

// bearerChallenge 判断响应是否带有 Bearer 质询。
func bearerChallenge(h http.Header) bool {
	for _, v := range h.Values("WWW-Authenticate") {
		if strings.Contains(strings.ToLower(v), "bearer") {
			return true
		}
	}
	return false
}

func parseRetryAfter(v string, max time.Duration) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
		d := time.Duration(secs) * time.Second
		if max > 0 && d > max {
			d = max
		}
		return d
	}
	if t, err := http.ParseTime(v); err == nil {
		d := time.Until(t)
		if d < 0 {
			return 0
		}
		if max > 0 && d > max {
			d = max
		}
		return d
	}
	return 0
}

// SanitizeMessage 压缩空白并截断，避免把上游 HTML 或凭证回显给客户端。
func SanitizeMessage(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	lastSpace := false
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		if r == ' ' {
			if lastSpace {
				continue
			}
			lastSpace = true
		} else {
			lastSpace = false
		}
		if b.Len() >= 300 {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// IsRetryable 判断错误是否可重试。
func IsRetryable(err error) bool {
	var ue *UpstreamError
	if errors.As(err, &ue) {
		return ue.Kind == ErrKindTransient
	}
	return false
}

// AsUpstreamError 提取 UpstreamError。
func AsUpstreamError(err error) (*UpstreamError, bool) {
	var ue *UpstreamError
	if errors.As(err, &ue) {
		return ue, true
	}
	return nil, false
}
