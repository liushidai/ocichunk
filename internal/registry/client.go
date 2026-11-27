// Package registry 实现受控的上游 Registry HTTP 客户端。
package registry

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// 规格中明确的请求分类，用于日志与策略判断。
type RequestKind string

const (
	KindBase       RequestKind = "base"
	KindBlobGet    RequestKind = "blob-get"
	KindBlobHead   RequestKind = "blob-head"
	KindBlobUpload RequestKind = "blob-upload"
	KindManifest   RequestKind = "manifest"
	KindTags       RequestKind = "tags"
	KindReferrers  RequestKind = "referrers"
	KindOtherRead  RequestKind = "other-read"
	KindOtherWrite RequestKind = "other-write"
)

// ErrForeignLocation 表示上游返回的 Location 指向非受信 origin（防 SSRF/凭证泄漏）。
var ErrForeignLocation = errors.New("上游 Location 指向非受信 origin")

// ErrTooManyRedirects 表示发生跨域重定向。
var ErrTooManyRedirects = errors.New("上游返回跨域重定向，已拒绝")

// ErrRequestTooLarge 表示上游请求体超过配置的 max_request_bytes。
// 这是最后一道防线：代理层应当在构造请求之前就拒绝超限的客户端请求体。
var ErrRequestTooLarge = errors.New("上游请求体超过配置上限")

// Client 封装上游访问。所有请求必须经由 Do / NewRequest，确保 origin 与凭证策略统一。
type Client struct {
	base     *url.URL
	http     *http.Client
	checker  *LocationChecker
	maxBytes int64
}

// Options 创建上游客户端。
type Options struct {
	BaseURL        *url.URL
	RequestTimeout time.Duration
	// MaxBytes 是单个上游请求体的硬上限（max_request_bytes）。
	// 已知长度的请求在 NewRequest 中直接拒绝；未知长度的请求体必须由调用方
	// 在有界缓冲中完整校验后再传入。
	MaxBytes int64
	// RootCAs 仅用于测试注入自签证书；生产必须为 nil，使用系统信任库。
	RootCAs *x509.CertPool
	// MinTLSVersion 默认为 TLS 1.2。
	MinTLSVersion uint16
}

// NewClient 创建严格校验 TLS、禁用自动重定向的上游客户端。
func NewClient(opts Options) (*Client, error) {
	if opts.BaseURL == nil {
		return nil, errors.New("缺少上游 URL")
	}
	minTLS := opts.MinTLSVersion
	if minTLS == 0 {
		minTLS = tls.VersionTLS12
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		// 严格验证上游证书，绝不 InsecureSkipVerify。
		TLSClientConfig: &tls.Config{MinVersion: minTLS, RootCAs: opts.RootCAs},
		// 不自动跟随重定向：Location 由调用方显式校验。
		DisableCompression: false,
	}
	return &Client{
		base: opts.BaseURL,
		http: &http.Client{
			Transport: transport,
			// 返回 ErrUseLastResponse 让 3xx 原样返回给调用方判断。
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		checker:  NewLocationChecker(opts.BaseURL),
		maxBytes: opts.MaxBytes,
	}, nil
}

// Base 返回上游根 URL。
func (c *Client) Base() *url.URL { return c.base }

// Checker 返回 Location 校验器。
func (c *Client) Checker() *LocationChecker { return c.checker }

// HTTP 暴露底层客户端，仅限需要自定义请求（如 Range 下载）的内部使用。
func (c *Client) HTTP() *http.Client { return c.http }

// Request 描述一次上游调用。
type Request struct {
	Method string
	// Path 是上游根之后、已转义的路径（见 NewRequest 的说明），必须以 / 开头。
	Path string
	// RawQuery 是不含 digest 追加的原始 query。
	RawQuery string
	Header   http.Header
	Body     io.Reader
	// ContentLength >= 0 时显式设置（0 表示空 body）。
	ContentLength int64
	// Auth 是已解析的 Authorization 头值，可为空。
	Auth string
	// Kind 仅用于日志。
	Kind RequestKind
}

// NewRequest 构造上游请求。
//
// Path 必须是**已转义**的路径（取自 Location 的 EscapedPath()，或由已校验的仓库名、digest
// 拼接而成），且以 / 开头。本函数不对其做任何二次转义：上游签发的上传地址对字节形式敏感
// （例如 tok%3Fen、签名 query），改写会导致上游拒绝请求。RawQuery 同样逐字节保留。
func (c *Client) NewRequest(ctx context.Context, r Request) (*http.Request, error) {
	if c.maxBytes > 0 && r.ContentLength > c.maxBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrRequestTooLarge, r.ContentLength, c.maxBytes)
	}
	// 必须是绝对路径：以 / 开头且不以 // 开头（后者在按引用解析时会被当作 authority，
	// 即「网络路径引用」，存在 host 混淆风险）。
	if !strings.HasPrefix(r.Path, "/") || strings.HasPrefix(r.Path, "//") {
		return nil, fmt.Errorf("上游请求路径必须是 / 开头的绝对路径: %q", r.Path)
	}
	// 只取上游的 scheme 与 host，把已转义的路径与 query 原样拼回，再整体解析：
	// 绝不能把已转义的路径赋给 URL.Path（那是解码后的形式，String() 会再次转义它）。
	base := *c.base
	base.Path, base.RawPath, base.RawQuery, base.Fragment, base.ForceQuery = "", "", "", "", false
	rawURL := base.String() + r.Path
	if r.RawQuery != "" {
		rawURL += "?" + r.RawQuery
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, rawURL, r.Body)
	if err != nil {
		return nil, err
	}
	for k, vs := range r.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if r.Auth != "" {
		req.Header.Set("Authorization", r.Auth)
	}
	if r.ContentLength >= 0 {
		req.ContentLength = r.ContentLength
		req.Header.Set("Content-Length", strconv.FormatInt(r.ContentLength, 10))
	}
	// 禁用透明压缩：转发必须保持内容零修改。
	req.Header.Set("Accept-Encoding", "identity")
	req.Host = c.base.Host
	if r.Kind != "" {
		req = req.WithContext(context.WithValue(req.Context(), kindKey{}, r.Kind))
	}
	return req, nil
}

// Do 执行请求。调用方负责关闭响应体。
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	return c.http.Do(req)
}

type kindKey struct{}

// KindOf 从 context 取出请求分类，供日志使用。
func KindOf(ctx context.Context) RequestKind {
	if v, ok := ctx.Value(kindKey{}).(RequestKind); ok {
		return v
	}
	return ""
}

// LocationChecker 校验上游 Location（含重定向 URL）必须是同一受信 origin。
type LocationChecker struct {
	scheme string
	host   string
	port   string
}

// NewLocationChecker 基于配置的上游 origin 构造校验器。
func NewLocationChecker(base *url.URL) *LocationChecker {
	return &LocationChecker{
		scheme: strings.ToLower(base.Scheme),
		host:   strings.ToLower(base.Hostname()),
		port:   normalizedPort(base),
	}
}

func normalizedPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// Resolve 把 Location（绝对或相对）解析为绝对 URL，并校验 origin。
func (l *LocationChecker) Resolve(base *url.URL, location string) (*url.URL, error) {
	location = strings.TrimSpace(location)
	if location == "" {
		return nil, errors.New("上游返回空 Location")
	}
	ref, err := url.Parse(location)
	if err != nil {
		return nil, fmt.Errorf("解析 Location 失败: %w", err)
	}
	if !ref.IsAbs() {
		if base == nil {
			return nil, errors.New("相对 Location 缺少 base")
		}
		ref = base.ResolveReference(ref)
	}
	if err := l.Validate(ref); err != nil {
		return nil, err
	}
	return ref, nil
}

// Validate 检查 URL 是否与受信上游一致（scheme/host/port）。
func (l *LocationChecker) Validate(u *url.URL) error {
	if u == nil {
		return errors.New("空 URL")
	}
	if strings.ToLower(u.Scheme) != l.scheme {
		return fmt.Errorf("%w: scheme=%s", ErrForeignLocation, u.Scheme)
	}
	if strings.ToLower(u.Hostname()) != l.host {
		return fmt.Errorf("%w: host=%s", ErrForeignLocation, u.Hostname())
	}
	if normalizedPort(u) != l.port {
		return fmt.Errorf("%w: port=%s", ErrForeignLocation, normalizedPort(u))
	}
	if u.User != nil {
		return fmt.Errorf("%w: 含用户信息", ErrForeignLocation)
	}
	return nil
}

// PathAndQuery 从受信绝对 URL 抽出 path 与 rawquery。
func PathAndQuery(u *url.URL) (path, rawQuery string) {
	return u.EscapedPath(), u.RawQuery
}

// WithDigest 在保留既有 query 的前提下追加 digest 参数。
//
// 既有 query 逐字节保留：不重排、不重新编码（签名对 `%20` 与 `+`、参数顺序等字节形式
// 敏感）。已存在 digest 参数时原位替换；digest 值本身按 query 规则转义（`:` → `%3A`）。
func WithDigest(rawQuery, digest string) string {
	escaped := "digest=" + url.QueryEscape(digest)
	parts := strings.Split(rawQuery, "&")
	out := make([]string, 0, len(parts)+1)
	replaced := false
	for _, kv := range parts {
		if kv == "" {
			continue
		}
		// 只有未转义的 "digest" 键才视为 digest 参数；畸形键（如 %64igest）原样保留，
		// 交给上游裁决，绝不借机改写签名 query。
		if key, _, _ := strings.Cut(kv, "="); key != "digest" {
			out = append(out, kv)
			continue
		}
		if !replaced {
			out = append(out, escaped)
			replaced = true
		}
	}
	if !replaced {
		out = append(out, escaped)
	}
	return strings.Join(out, "&")
}

// CloseBody 安全关闭响应体，丢弃剩余内容以复用连接。
func CloseBody(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.CopyN(io.Discard, resp.Body, 32<<10)
	_ = resp.Body.Close()
}

// Trace 返回带 httptrace 的 context，便于统计上游实际字节数。
func Trace(ctx context.Context) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{})
}
