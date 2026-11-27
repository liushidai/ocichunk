package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liushidai/ocichunk/internal/config"
)

func writeSecret(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCredentialNeverLeaksPassword(t *testing.T) {
	c := Credential{Username: "user", Password: "s3cr3t"}
	if strings.Contains(c.String(), "s3cr3t") {
		t.Fatal("String() 泄漏了密码")
	}
	if !strings.Contains(c.BasicValue(), "Basic ") {
		t.Fatal("BasicValue 格式错误")
	}
}

func TestSecretSourceTrimsTrailingNewline(t *testing.T) {
	dir := t.TempDir()
	src := NewSecretSource(config.AuthConfig{
		Mode:         config.AuthModeBasic,
		UsernameFile: writeSecret(t, dir, "u", "alice\n"),
		PasswordFile: writeSecret(t, dir, "p", "pass\n"),
	})
	cred, err := src.Load()
	if err != nil {
		t.Fatal(err)
	}
	if cred.Username != "alice" || cred.Password != "pass" {
		t.Fatalf("凭证解析错误: %+v", cred)
	}
}

func TestSecretSourceRejectsMultiline(t *testing.T) {
	dir := t.TempDir()
	src := NewSecretSource(config.AuthConfig{
		UsernameFile: writeSecret(t, dir, "u", "a\nb"),
		PasswordFile: writeSecret(t, dir, "p", "p"),
	})
	if _, err := src.Load(); err == nil {
		t.Fatal("多行 secret 必须拒绝")
	}
}

func TestSecretSourceRejectsEmpty(t *testing.T) {
	dir := t.TempDir()
	src := NewSecretSource(config.AuthConfig{
		UsernameFile: writeSecret(t, dir, "u", ""),
		PasswordFile: writeSecret(t, dir, "p", "p"),
	})
	if _, err := src.Load(); err == nil {
		t.Fatal("空 secret 必须拒绝")
	}
}

func TestUpstreamModes(t *testing.T) {
	// 透传：有凭证时原样返回。
	u := NewUpstream(config.AuthConfig{Mode: config.AuthModePassthrough})
	got, err := u.Apply("Basic abc")
	if err != nil || got != "Basic abc" {
		t.Fatalf("透传错误: %q %v", got, err)
	}
	// 透传：无凭证时返回空，不报错。
	got, err = u.Apply("")
	if err != nil || got != "" {
		t.Fatalf("匿名透传错误: %q %v", got, err)
	}

	// 托管：忽略客户端凭证，注入自己的。
	dir := t.TempDir()
	managed := NewUpstream(config.AuthConfig{
		Mode:         config.AuthModeBasic,
		UsernameFile: writeSecret(t, dir, "u", "svc"),
		PasswordFile: writeSecret(t, dir, "p", "svcpass"),
	})
	got, err = managed.Apply("Basic client-should-be-dropped")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "client-should-be-dropped") {
		t.Fatal("托管模式不应保留客户端凭证")
	}
	c := Credential{Username: "svc", Password: "svcpass"}
	if got != c.BasicValue() {
		t.Fatalf("托管模式应注入上游凭证: %q", got)
	}
}
