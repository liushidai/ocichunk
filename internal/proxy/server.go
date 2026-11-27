// Package proxy 实现 OCI 请求代理与分片上传转换。
//
// 文件划分：server.go 负责构造、路由分发与上游调用超时；forward.go 负责普通请求的透明
// 转发；upload_handlers.go 负责上传会话相关端点；headers.go 汇集响应头改写与错误输出工具。
package proxy

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/liushidai/ocichunk/internal/auth"
	"github.com/liushidai/ocichunk/internal/config"
	"github.com/liushidai/ocichunk/internal/observability"
	"github.com/liushidai/ocichunk/internal/registry"
	"github.com/liushidai/ocichunk/internal/upload"
)

// Server 是 OCIChunk 的 HTTP 处理器。
type Server struct {
	cfg    *config.Config
	log    *slog.Logger
	client *registry.Client
	upAuth *auth.Upstream
	up     *upload.Upstream
	str    *upload.Streamer
	sess   *upload.Manager
	basic  *auth.BasicAuth
	health *observability.Health
	mux    *http.ServeMux

	// 上传并发信号量，覆盖任何缓冲分配之前。
	sem chan struct{}
	// bodySem 限制同时在内存中缓冲的未知长度转发请求体数量（容量 1），
	// 保证这部分额外内存最多为 max_request_bytes。
	bodySem chan struct{}
}

// New 创建代理服务器。
func New(cfg *config.Config, log *slog.Logger) (*Server, error) {
	return NewWithOptions(cfg, log, Options{})
}

// Options 是仅对测试开放的注入点；生产部署留空使用系统信任库。
type Options struct {
	// UpstreamRootCAs 用于测试时信任自签上游证书。生产必须为 nil。
	UpstreamRootCAs *x509.CertPool
}

// NewWithOptions 创建代理服务器并允许注入测试根证书。
func NewWithOptions(cfg *config.Config, log *slog.Logger, opts Options) (*Server, error) {
	// 认证边界即使绕过配置加载也必须成立，否则代理会把本地凭证透传给上游。
	if err := cfg.AuthBoundaryError(); err != nil {
		return nil, err
	}
	client, err := registry.NewClient(registry.Options{
		BaseURL:        cfg.UpstreamURL(),
		RequestTimeout: cfg.Upload.RequestTimeout,
		MaxBytes:       cfg.Upload.MaxRequestBytes,
		RootCAs:        opts.UpstreamRootCAs,
	})
	if err != nil {
		return nil, err
	}
	upAuth := auth.NewUpstream(cfg.Upstream.Auth)
	if err := upAuth.Preflight(); err != nil {
		return nil, fmt.Errorf("上游凭证预检失败: %w", err)
	}
	manager := upload.NewManager(cfg.Upload.MaxSessions, cfg.Upload.SessionIdleTimeout)
	manager.Start()

	up := upload.NewUpstream(client, upAuth, cfg.Upload)
	up.SetPatchObserver(func(sent, start, confirmed int64) {
		log.Info("上游分片已确认",
			"patch_bytes", sent,
			"range_start", start,
			"confirmed", confirmed,
		)
	})
	streamer := upload.NewStreamer(up, upload.Config{
		ChunkBytes:     cfg.Upload.ChunkBytes,
		MaxRequest:     cfg.Upload.MaxRequestBytes,
		MaxRetries:     cfg.Upload.MaxRetries,
		RetryBase:      cfg.Upload.RetryBase,
		RetryMax:       cfg.Upload.RetryMax,
		RequestTimeout: cfg.Upload.RequestTimeout,
	}, manager)

	s := &Server{
		cfg:     cfg,
		log:     log,
		client:  client,
		upAuth:  upAuth,
		up:      up,
		str:     streamer,
		sess:    manager,
		sem:     make(chan struct{}, cfg.Upload.MaxConcurrent),
		bodySem: make(chan struct{}, 1),
	}
	if cfg.Server.Auth.Mode == config.AuthModeBasic {
		s.basic = auth.NewBasicAuth(auth.NewSecretSource(cfg.Server.Auth), "ocichunk")
	}
	s.health = observability.NewHealth(func() error {
		if s.sess == nil {
			return errors.New("会话管理器未初始化")
		}
		return nil
	})

	mux := http.NewServeMux()
	mux.Handle("/healthz", s.health.Handler())
	mux.Handle("/readyz", s.health.Handler())
	mux.HandleFunc("/v2/", s.handleV2)
	mux.HandleFunc("/v2", s.handleV2)
	s.mux = mux
	return s, nil
}

// Close 释放后台资源。
func (s *Server) Close() {
	s.sess.Close()
}

// Handler 返回带中间件的根处理器。
func (s *Server) Handler() http.Handler {
	return observability.Logging(s.mux, s.log)
}

// Health 暴露健康检查器（用于测试）。
func (s *Server) Health() *observability.Health { return s.health }

// Sessions 暴露会话管理器（用于测试）。
func (s *Server) Sessions() *upload.Manager { return s.sess }

// upstreamDeadline 为一次上游调用套上 request_timeout：从发出请求到收到响应头为止。
//
// stop 必须在 client.Do 返回后立即调用，此后响应体不再受该超时约束——大 Blob 下载的
// 流式转发可以持续任意久，只受客户端连接约束；请求体阶段（含未知长度请求体的缓冲转发）
// 仍完整覆盖在超时之内。done 必须由调用方 defer，用于释放资源。
type upstreamDeadline struct {
	timer    *time.Timer
	cancel   context.CancelFunc
	timedOut atomic.Bool
}

// stop 停止计时，不取消 context：响应头已收到，响应体交给调用方流式读取。
func (d *upstreamDeadline) stop() {
	if d.timer != nil {
		d.timer.Stop()
	}
}

// done 释放资源：停止计时并取消 context（响应体此时已读完或不再需要）。
func (d *upstreamDeadline) done() {
	d.stop()
	d.cancel()
}

// expired 报告本次调用是否因 request_timeout 超时而被取消。
func (d *upstreamDeadline) expired() bool { return d.timedOut.Load() }

// withUpstreamDeadline 派生受 request_timeout 约束的上游调用 context。
// request_timeout 未配置（<= 0）时只跟随父 context。
func (s *Server) withUpstreamDeadline(parent context.Context) (context.Context, *upstreamDeadline) {
	ctx, cancel := context.WithCancel(parent)
	d := &upstreamDeadline{cancel: cancel}
	if timeout := s.cfg.Upload.RequestTimeout; timeout > 0 {
		d.timer = time.AfterFunc(timeout, func() {
			d.timedOut.Store(true)
			cancel()
		})
	}
	return ctx, d
}

// writeUpstreamCallError 把一次上游调用的失败映射为客户端响应：
// request_timeout 超时 → 504 TIMEOUT；客户端已断开 → 不再写响应；其余 → 502。
// d 是发起该调用时得到的计时器（可为 nil）。
func (s *Server) writeUpstreamCallError(w http.ResponseWriter, r *http.Request, d *upstreamDeadline, err error, fallbackCode, fallbackMsg string) {
	if r.Context().Err() != nil && (d == nil || !d.expired()) {
		// 客户端已断开，无法写响应。
		return
	}
	if errors.Is(err, context.DeadlineExceeded) || (d != nil && d.expired()) {
		writeOCIError(w, http.StatusGatewayTimeout, "TIMEOUT", "上游响应超时")
		return
	}
	writeOCIError(w, http.StatusBadGateway, fallbackCode, fallbackMsg)
}

func (s *Server) handleV2(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	log := observability.Logger(ctx)

	// 认证边界：先校验本地凭证，再决定是否透传或注入上游凭证。
	if s.basic != nil {
		if err := s.basic.Validate(r); err != nil {
			// 本地认证失败：不查询上游，不泄漏任何上游信息。
			s.basic.Challenge(w)
			writeOCIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "需要代理认证")
			return
		}
	}
	// 本地认证通过后，Authorization 不再向下游传播。
	clientAuth := ""
	if s.cfg.Upstream.Auth.Mode == config.AuthModePassthrough {
		clientAuth = r.Header.Get("Authorization")
	}

	path := r.URL.Path
	if path == "/v2" || path == "/v2/" {
		s.handleBase(w, r, clientAuth)
		return
	}

	route, err := ParseRoute(r.Method, path)
	if err != nil {
		status := http.StatusBadRequest
		code := "UNSUPPORTED"
		if errors.Is(err, ErrMethodNotAllowed) {
			status = http.StatusMethodNotAllowed
			code = "UNSUPPORTED"
		} else if errors.Is(err, ErrUnclassified) {
			status = http.StatusForbidden
			code = "DENIED"
		}
		log.Warn("拒绝请求", "reason", err.Error(), "status", status)
		writeOCIError(w, status, code, err.Error())
		return
	}

	switch route.Kind {
	case registry.KindBlobUpload:
		s.handleUpload(w, r, route, clientAuth)
	case registry.KindBlobGet, registry.KindBlobHead, registry.KindManifest,
		registry.KindTags, registry.KindReferrers, registry.KindOtherRead,
		registry.KindOtherWrite:
		// 透明转发（含 Manifest PUT / DELETE）。是否携带写请求体由 forward 按
		// 实际请求体统一施加大小上限，不依赖路由类别。
		s.forward(w, r, route, clientAuth)
	default:
		writeOCIError(w, http.StatusForbidden, "DENIED", "拒绝未分类请求")
	}
}
