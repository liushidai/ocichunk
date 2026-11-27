package config

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// 默认值集中定义，便于测试与文档保持一致。
const (
	DefaultListen                   = ":8080"
	DefaultChunkBytes         int64 = 16777216
	DefaultMaxRequestBytes    int64 = 67108864
	DefaultMaxConcurrent            = 2
	DefaultMaxRetries               = 5
	DefaultRetryBase                = time.Second
	DefaultRetryMax                 = 15 * time.Second
	DefaultRequestTimeout           = 120 * time.Second
	DefaultSessionIdleTimeout       = 30 * time.Minute
	DefaultMaxSessions              = 128
	DefaultLogLevel                 = "info"
	DefaultLogFormat                = "json"
)

// AuthMode 描述认证模式。
type AuthMode string

const (
	AuthModeNone        AuthMode = "none"
	AuthModePassthrough AuthMode = "passthrough"
	AuthModeBasic       AuthMode = "basic"
)

// AuthConfig 同时用于 server.auth 与 upstream.auth。
// 凭证只从只读文件读取，禁止直接写入 YAML。
type AuthConfig struct {
	Mode         AuthMode `yaml:"mode"`
	UsernameFile string   `yaml:"username_file"`
	PasswordFile string   `yaml:"password_file"`
}

// TLSConfig 是可选的服务端 TLS 配置。两者必须同时提供。
type TLSConfig struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// ServerConfig 对应 server: 节。
type ServerConfig struct {
	Listen string     `yaml:"listen"`
	Auth   AuthConfig `yaml:"auth"`
	TLS    TLSConfig  `yaml:"tls"`
}

// UpstreamConfig 对应 upstream: 节。
type UpstreamConfig struct {
	URL  string     `yaml:"url"`
	Auth AuthConfig `yaml:"auth"`
}

// UploadConfig 对应 upload: 节。
type UploadConfig struct {
	ChunkBytes         int64         `yaml:"chunk_bytes"`
	MaxRequestBytes    int64         `yaml:"max_request_bytes"`
	MaxConcurrent      int           `yaml:"max_concurrent"`
	MaxRetries         int           `yaml:"max_retries"`
	RetryBase          time.Duration `yaml:"retry_base"`
	RetryMax           time.Duration `yaml:"retry_max"`
	RequestTimeout     time.Duration `yaml:"request_timeout"`
	SessionIdleTimeout time.Duration `yaml:"session_idle_timeout"`
	MaxSessions        int           `yaml:"max_sessions"`
}

// LogConfig 对应 log: 节。
type LogConfig struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// Config 是完整配置。
type Config struct {
	Server   ServerConfig   `yaml:"server"`
	Upstream UpstreamConfig `yaml:"upstream"`
	Upload   UploadConfig   `yaml:"upload"`
	Log      LogConfig      `yaml:"log"`
}

// rawDuration 让 YAML 中的 "1s" 之类字符串可被解析为 time.Duration。
type rawDuration time.Duration

func (d *rawDuration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return fmt.Errorf("需要 Go duration 字符串（如 1s、30m）: %w", err)
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("非法 duration %q: %w", s, err)
	}
	*d = rawDuration(parsed)
	return nil
}

// fileConfig 是 YAML 反序列化用的镜像结构，duration 用可变类型承接。
type fileConfig struct {
	Server struct {
		Listen string     `yaml:"listen"`
		Auth   AuthConfig `yaml:"auth"`
		TLS    TLSConfig  `yaml:"tls"`
	} `yaml:"server"`
	Upstream struct {
		URL  string     `yaml:"url"`
		Auth AuthConfig `yaml:"auth"`
	} `yaml:"upstream"`
	Upload struct {
		ChunkBytes      int64 `yaml:"chunk_bytes"`
		MaxRequestBytes int64 `yaml:"max_request_bytes"`
		MaxConcurrent   int   `yaml:"max_concurrent"`
		// MaxRetries 用指针承接：0（不重试）是合法的显式取值，必须与「省略」区分开。
		MaxRetries         *int        `yaml:"max_retries"`
		RetryBase          rawDuration `yaml:"retry_base"`
		RetryMax           rawDuration `yaml:"retry_max"`
		RequestTimeout     rawDuration `yaml:"request_timeout"`
		SessionIdleTimeout rawDuration `yaml:"session_idle_timeout"`
		MaxSessions        int         `yaml:"max_sessions"`
	} `yaml:"upload"`
	Log LogConfig `yaml:"log"`
}

// Load 读取并校验配置文件。
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置文件失败: %w", err)
	}
	return Parse(data)
}

// valueOrDefault 返回指针指向的值；指针为 nil（字段省略）时返回默认值。
func valueOrDefault(v *int, def int) int {
	if v == nil {
		return def
	}
	return *v
}

// Parse 解析 YAML 字节并校验。未知字段会被拒绝。
func Parse(data []byte) (*Config, error) {
	var fc fileConfig
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&fc); err != nil {
		return nil, fmt.Errorf("解析配置失败: %w", err)
	}

	cfg := &Config{
		Server: ServerConfig{
			Listen: strings.TrimSpace(fc.Server.Listen),
			Auth:   fc.Server.Auth,
			TLS:    fc.Server.TLS,
		},
		Upstream: UpstreamConfig{
			URL:  strings.TrimSpace(fc.Upstream.URL),
			Auth: fc.Upstream.Auth,
		},
		Upload: UploadConfig{
			ChunkBytes:      fc.Upload.ChunkBytes,
			MaxRequestBytes: fc.Upload.MaxRequestBytes,
			MaxConcurrent:   fc.Upload.MaxConcurrent,
			// max_retries 的默认值只对「省略」生效：显式的 0 表示不重试，不能被覆盖。
			MaxRetries:         valueOrDefault(fc.Upload.MaxRetries, DefaultMaxRetries),
			RetryBase:          time.Duration(fc.Upload.RetryBase),
			RetryMax:           time.Duration(fc.Upload.RetryMax),
			RequestTimeout:     time.Duration(fc.Upload.RequestTimeout),
			SessionIdleTimeout: time.Duration(fc.Upload.SessionIdleTimeout),
			MaxSessions:        fc.Upload.MaxSessions,
		},
		Log: fc.Log,
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// applyDefaults 只在字段缺省（零值）时套用默认值，显式配置的非法值留给校验报错。
// 例外是 upload.max_retries：0 是合法取值，其默认值在 Parse 中按字段是否省略决定。
func (c *Config) applyDefaults() {
	if c.Server.Listen == "" {
		c.Server.Listen = DefaultListen
	}
	if c.Server.Auth.Mode == "" {
		c.Server.Auth.Mode = AuthModeNone
	}
	if c.Upstream.Auth.Mode == "" {
		c.Upstream.Auth.Mode = AuthModePassthrough
	}
	if c.Upload.ChunkBytes == 0 {
		c.Upload.ChunkBytes = DefaultChunkBytes
	}
	if c.Upload.MaxRequestBytes == 0 {
		c.Upload.MaxRequestBytes = DefaultMaxRequestBytes
	}
	if c.Upload.MaxConcurrent == 0 {
		c.Upload.MaxConcurrent = DefaultMaxConcurrent
	}
	// max_retries 不在这里套用默认值：0 是合法的显式取值，默认值由 Parse 按「字段是否
	// 省略」决定。直接构造的 Config 中 MaxRetries 为 0 即表示不重试。
	if c.Upload.RetryBase == 0 {
		c.Upload.RetryBase = DefaultRetryBase
	}
	if c.Upload.RetryMax == 0 {
		c.Upload.RetryMax = DefaultRetryMax
	}
	if c.Upload.RequestTimeout == 0 {
		c.Upload.RequestTimeout = DefaultRequestTimeout
	}
	if c.Upload.SessionIdleTimeout == 0 {
		c.Upload.SessionIdleTimeout = DefaultSessionIdleTimeout
	}
	if c.Upload.MaxSessions == 0 {
		c.Upload.MaxSessions = DefaultMaxSessions
	}
	if c.Log.Level == "" {
		c.Log.Level = DefaultLogLevel
	}
	if c.Log.Format == "" {
		c.Log.Format = DefaultLogFormat
	}
}

// Validate 校验配置是否符合规格。返回错误时调用方必须拒绝启动。
func (c *Config) Validate() error {
	var errs []error

	if strings.TrimSpace(c.Server.Listen) == "" {
		errs = append(errs, errors.New("server.listen 不能为空"))
	} else if _, _, err := net.SplitHostPort(c.Server.Listen); err != nil {
		errs = append(errs, fmt.Errorf("server.listen 非法: %w", err))
	}
	if err := validateAuthMode("server.auth.mode", c.Server.Auth.Mode, AuthModeNone, AuthModeBasic); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, validateAuthConfig("server.auth", c.Server.Auth, AuthModeBasic)...)

	if tls := c.Server.TLS; tls.CertFile != "" || tls.KeyFile != "" {
		if tls.CertFile == "" || tls.KeyFile == "" {
			errs = append(errs, errors.New("server.tls.cert_file 与 server.tls.key_file 必须同时配置"))
		} else {
			if err := validateReadableFile(tls.CertFile, "server.tls.cert_file"); err != nil {
				errs = append(errs, err)
			}
			if err := validateReadableFile(tls.KeyFile, "server.tls.key_file"); err != nil {
				errs = append(errs, err)
			}
		}
	}

	if c.Upstream.URL == "" {
		errs = append(errs, errors.New("upstream.url 为必填项，不能为空"))
	} else if err := validateUpstreamURL(c.Upstream.URL); err != nil {
		errs = append(errs, err)
	}

	if err := validateAuthMode("upstream.auth.mode", c.Upstream.Auth.Mode, AuthModePassthrough, AuthModeBasic); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, validateAuthConfig("upstream.auth", c.Upstream.Auth, AuthModeBasic)...)

	if err := c.AuthBoundaryError(); err != nil {
		errs = append(errs, err)
	}

	if c.Upload.ChunkBytes <= 0 {
		errs = append(errs, errors.New("upload.chunk_bytes 必须为正数"))
	}
	if c.Upload.MaxRequestBytes <= 0 {
		errs = append(errs, errors.New("upload.max_request_bytes 必须为正数"))
	}
	if c.Upload.ChunkBytes > 0 && c.Upload.MaxRequestBytes > 0 && c.Upload.ChunkBytes > c.Upload.MaxRequestBytes {
		errs = append(errs, fmt.Errorf("upload.chunk_bytes(%d) 不能大于 upload.max_request_bytes(%d)", c.Upload.ChunkBytes, c.Upload.MaxRequestBytes))
	}
	if c.Upload.MaxConcurrent < 1 || c.Upload.MaxConcurrent > 64 {
		errs = append(errs, errors.New("upload.max_concurrent 必须在 1..64"))
	}
	if c.Upload.MaxRetries < 0 || c.Upload.MaxRetries > 100 {
		errs = append(errs, errors.New("upload.max_retries 必须在 0..100"))
	}
	if c.Upload.RetryBase <= 0 {
		errs = append(errs, errors.New("upload.retry_base 必须为正 duration"))
	}
	if c.Upload.RetryMax <= 0 {
		errs = append(errs, errors.New("upload.retry_max 必须为正 duration"))
	}
	if c.Upload.RetryBase > c.Upload.RetryMax {
		errs = append(errs, errors.New("upload.retry_base 不能大于 upload.retry_max"))
	}
	if c.Upload.RequestTimeout <= 0 {
		errs = append(errs, errors.New("upload.request_timeout 必须为正 duration"))
	}
	if c.Upload.SessionIdleTimeout <= 0 {
		errs = append(errs, errors.New("upload.session_idle_timeout 必须为正 duration"))
	}
	if c.Upload.MaxSessions < 1 || c.Upload.MaxSessions > 100000 {
		errs = append(errs, errors.New("upload.max_sessions 必须在 1..100000"))
	}
	if !validLogLevel(c.Log.Level) {
		errs = append(errs, fmt.Errorf("log.level 非法: %q（可选 debug/info/warn/error）", c.Log.Level))
	}
	if c.Log.Format != "json" && c.Log.Format != "text" {
		errs = append(errs, fmt.Errorf("log.format 非法: %q（可选 json/text）", c.Log.Format))
	}

	return errors.Join(errs...)
}

// AuthBoundaryError 校验代理自身认证与上游认证的组合是否满足认证边界（规格 5.2）。
//
// 受支持的组合只有两种：
//   - server none   + upstream passthrough：客户端凭证原样透传；
//   - server basic  + upstream basic：先验证本地凭证，再注入独立的托管凭证。
//
// 其余组合一律拒绝：
//   - upstream basic 而没有本地认证：任何能访问代理的人都能使用托管凭证；
//   - server basic 而上游透传：客户端发给代理的 Authorization（即本地凭证）会被原样
//     转发到上游，同一个凭证产生两种语义并泄漏给上游。
//
// 配置加载与代理构造都会调用它，即使绕过配置加载直接构造 Config 也无法带病启动。
func (c *Config) AuthBoundaryError() error {
	// 直接构造的 Config 可能尚未套用默认值：上游模式为空时等价于默认的透传。
	upstream := c.Upstream.Auth.Mode
	if upstream == "" {
		upstream = AuthModePassthrough
	}
	switch {
	case upstream == AuthModeBasic && c.Server.Auth.Mode != AuthModeBasic:
		return errors.New("upstream.auth.mode=basic 要求 server.auth.mode=basic（托管凭证默认必须要求本地认证）")
	case c.Server.Auth.Mode == AuthModeBasic && upstream == AuthModePassthrough:
		return errors.New("server.auth.mode=basic 不能与 upstream.auth.mode=passthrough 同时启用（本地凭证会被透传给上游）；请将 upstream.auth.mode 设为 basic")
	}
	return nil
}

// Summary 返回不含敏感信息的配置摘要，供启动日志打印。
func (c *Config) Summary() string {
	return fmt.Sprintf(
		"listen=%s tls=%t server_auth=%s upstream=%s upstream_auth=%s chunk_bytes=%d max_request_bytes=%d max_concurrent=%d max_retries=%d request_timeout=%s session_idle_timeout=%s max_sessions=%d log_level=%s log_format=%s",
		c.Server.Listen,
		c.Server.TLS.CertFile != "",
		c.Server.Auth.Mode,
		c.Upstream.URL,
		c.Upstream.Auth.Mode,
		c.Upload.ChunkBytes,
		c.Upload.MaxRequestBytes,
		c.Upload.MaxConcurrent,
		c.Upload.MaxRetries,
		c.Upload.RequestTimeout,
		c.Upload.SessionIdleTimeout,
		c.Upload.MaxSessions,
		c.Log.Level,
		c.Log.Format,
	)
}

// UpstreamURL 返回解析后的上游 URL，Validate 已保证其合法。
func (c *Config) UpstreamURL() *url.URL {
	u, _ := url.Parse(c.Upstream.URL)
	return u
}

func validateAuthConfig(prefix string, a AuthConfig, basicMode AuthMode) []error {
	var errs []error
	hasFiles := a.UsernameFile != "" || a.PasswordFile != ""
	if a.Mode == basicMode {
		if a.UsernameFile == "" {
			errs = append(errs, fmt.Errorf("%s.username_file 在 basic 模式下必填", prefix))
		}
		if a.PasswordFile == "" {
			errs = append(errs, fmt.Errorf("%s.password_file 在 basic 模式下必填", prefix))
		}
		if a.UsernameFile != "" {
			if err := validateSecretFile(a.UsernameFile, prefix+".username_file"); err != nil {
				errs = append(errs, err)
			}
		}
		if a.PasswordFile != "" {
			if err := validateSecretFile(a.PasswordFile, prefix+".password_file"); err != nil {
				errs = append(errs, err)
			}
		}
		if a.UsernameFile != "" && a.UsernameFile == a.PasswordFile {
			errs = append(errs, fmt.Errorf("%s.username_file 与 password_file 不能指向同一文件", prefix))
		}
	} else if hasFiles {
		errs = append(errs, fmt.Errorf("%s.username_file/password_file 仅在 basic 模式下允许配置", prefix))
	}
	return errs
}

func validateSecretFile(path, field string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("%s 不能为空", field)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s 无法访问: %w", field, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%s 不能是目录: %s", field, path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s 权限过于宽松（%04o），要求宿主 0600 或等效最小权限", field, info.Mode().Perm())
	}
	return nil
}

func validateReadableFile(path, field string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s 无法访问: %w", field, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%s 不能是目录: %s", field, path)
	}
	return nil
}

func validateAuthMode(field string, mode AuthMode, allowed ...AuthMode) error {
	for _, a := range allowed {
		if mode == a {
			return nil
		}
	}
	names := make([]string, 0, len(allowed))
	for _, a := range allowed {
		names = append(names, string(a))
	}
	return fmt.Errorf("%s 非法: %q（可选 %s）", field, mode, strings.Join(names, "/"))
}

func validateUpstreamURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("upstream.url 解析失败: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("upstream.url 必须使用 https: %s", raw)
	}
	if u.Host == "" {
		return errors.New("upstream.url 缺少 host")
	}
	if u.User != nil {
		return errors.New("upstream.url 禁止包含用户信息（凭证请用 auth.basic 文件）")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return errors.New("upstream.url 禁止包含 query")
	}
	if u.Fragment != "" {
		return errors.New("upstream.url 禁止包含 fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("upstream.url 不能包含路径: %q", u.Path)
	}
	if strings.ContainsAny(u.Host, " \t\r\n") {
		return errors.New("upstream.url host 非法")
	}
	return nil
}

func validLogLevel(level string) bool {
	switch strings.ToLower(level) {
	case "debug", "info", "warn", "error":
		return true
	}
	return false
}

// ProbeTarget 返回本机健康检查应使用的 scheme 与可直连地址，与监听协议保持一致。
// 配置了服务端证书时监听的是 HTTPS，探针必须走 HTTPS，否则正常实例会被判为不健康。
func ProbeTarget(listen string, tlsEnabled bool) (scheme, addr string) {
	scheme = "http"
	if tlsEnabled {
		scheme = "https"
	}
	return scheme, LocalAddr(listen)
}

// ProbeServerName 从服务端证书中选择用于 TLS 校验的名字（优先 DNS SAN，其次 IP SAN）。
// 健康检查直连 127.0.0.1，而证书通常不包含该 IP，因此必须改用证书自身的名字做校验。
func ProbeServerName(leaf *x509.Certificate) (string, error) {
	if leaf == nil {
		return "", errors.New("服务端证书为空")
	}
	if len(leaf.DNSNames) > 0 {
		return leaf.DNSNames[0], nil
	}
	if len(leaf.IPAddresses) > 0 {
		return leaf.IPAddresses[0].String(), nil
	}
	return "", errors.New("服务端证书不含 SAN（DNS 或 IP），健康检查无法校验证书，请为证书添加 subjectAltName")
}

// LocalAddr 把 ":8080" / "0.0.0.0:8080" / "[::]:8080" 转为 127.0.0.1:8080。
func LocalAddr(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		return net.JoinHostPort("127.0.0.1", port)
	}
	return listen
}
