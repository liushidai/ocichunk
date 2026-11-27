// Package auth 实现代理自身 Basic 认证与上游凭证注入。
package auth

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/liushidai/ocichunk/internal/config"
)

// ErrInvalidCredentials 表示本地 Basic 校验失败。
var ErrInvalidCredentials = errors.New("凭证无效")

// Credential 是一组用户名/密码。String 方法永远不会输出密码。
type Credential struct {
	Username string
	Password string
}

// BasicValue 返回 HTTP Basic 认证头的值。仅用于构造上游请求。
func (c Credential) BasicValue() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(c.Username+":"+c.Password))
}

// String 用于日志与错误输出，绝不泄漏密码。
func (c Credential) String() string {
	return "credential(user=" + c.Username + ")"
}

// SecretSource 延迟读取凭证文件，避免在启动日志中留下内容。
type SecretSource struct {
	usernameFile string
	passwordFile string

	mu        sync.RWMutex
	cached    *Credential
	loadedAt  time.Time
	cacheTTL  time.Duration
	loadError error
}

// NewSecretSource 基于配置创建凭证来源。
func NewSecretSource(ac config.AuthConfig) *SecretSource {
	return &SecretSource{
		usernameFile: ac.UsernameFile,
		passwordFile: ac.PasswordFile,
		cacheTTL:     30 * time.Second,
	}
}

// Load 读取凭证文件。文件内容去掉尾部换行。带短缓存以避免每请求一次磁盘读。
func (s *SecretSource) Load() (Credential, error) {
	s.mu.RLock()
	if s.cached != nil && time.Since(s.loadedAt) < s.cacheTTL {
		cred := *s.cached
		s.mu.RUnlock()
		return cred, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached != nil && time.Since(s.loadedAt) < s.cacheTTL {
		return *s.cached, nil
	}
	user, err := readSecretFile(s.usernameFile)
	if err != nil {
		return Credential{}, fmt.Errorf("读取上游用户名失败: %w", err)
	}
	pass, err := readSecretFile(s.passwordFile)
	if err != nil {
		return Credential{}, fmt.Errorf("读取上游密码失败: %w", err)
	}
	cred := Credential{Username: user, Password: pass}
	s.cached = &cred
	s.loadedAt = time.Now()
	return cred, nil
}

func readSecretFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	// 只去掉行尾，不允许文件内有内嵌换行造成误读。
	v := strings.TrimRight(string(b), "\r\n")
	if strings.ContainsAny(v, "\r\n") {
		return "", errors.New("secret 文件含多行内容")
	}
	if v == "" {
		return "", errors.New("secret 文件内容为空")
	}
	return v, nil
}

// BasicAuth 校验客户端提供的 Basic 凭证，使用常量时间比较。
type BasicAuth struct {
	source      *SecretSource
	realm       string
	maxFailures int
}

// NewBasicAuth 创建本地 Basic 认证器。
func NewBasicAuth(source *SecretSource, realm string) *BasicAuth {
	if realm == "" {
		realm = "ocichunk"
	}
	return &BasicAuth{source: source, realm: realm, maxFailures: 10}
}

// Validate 校验请求。返回 nil 表示通过。
func (b *BasicAuth) Validate(r *http.Request) error {
	user, pass, ok := r.BasicAuth()
	if !ok {
		return ErrInvalidCredentials
	}
	want, err := b.source.Load()
	if err != nil {
		return err
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(want.Username)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(want.Password)) == 1
	if !userOK || !passOK {
		return ErrInvalidCredentials
	}
	return nil
}

// Challenge 写入标准 Basic 认证 challenge。
func (b *BasicAuth) Challenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm=%q, charset="UTF-8"`, b.realm))
}

// Upstream 描述一次上游调用应使用的认证方式。
type Upstream struct {
	mode   config.AuthMode
	source *SecretSource
}

// NewUpstream 创建上游认证策略。
func NewUpstream(ac config.AuthConfig) *Upstream {
	u := &Upstream{mode: ac.Mode}
	if ac.Mode == config.AuthModeBasic {
		u.source = NewSecretSource(ac)
	}
	return u
}

// Mode 返回配置的认证模式。
func (u *Upstream) Mode() config.AuthMode {
	return u.mode
}

// Apply 为上游请求设置 Authorization。
// 透传模式下同时返回客户端原始 Authorization，便于重试时保持同一凭证。
// 返回空字符串表示不需要认证头。
func (u *Upstream) Apply(clientAuth string) (string, error) {
	switch u.mode {
	case config.AuthModePassthrough:
		// 没有客户端凭证时也允许匿名访问：部分内网 Registry 只读不鉴权。
		return clientAuth, nil
	case config.AuthModeBasic:
		cred, err := u.source.Load()
		if err != nil {
			return "", err
		}
		return cred.BasicValue(), nil
	default:
		return "", fmt.Errorf("未知上游认证模式 %q", u.mode)
	}
}

// Preflight 在启动时验证托管凭证可读，避免运行时才发现配置问题。
func (u *Upstream) Preflight() error {
	if u.mode != config.AuthModeBasic {
		return nil
	}
	if _, err := u.source.Load(); err != nil {
		return err
	}
	return nil
}
