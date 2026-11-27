package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/liushidai/ocichunk/internal/config"
	"github.com/liushidai/ocichunk/internal/proxy"
)

// 服务端启用 TLS 后，内置健康检查必须与监听协议一致，且不得关闭证书校验。

// certSpec 描述一张用于测试的服务端证书。
type certSpec struct {
	dnsNames []string
	ips      []net.IP
	// cnOnly 为 true 时不带任何 SAN（只有 Common Name 的旧式证书）。
	cnOnly bool
}

// writeCert 生成自签名证书与私钥，返回 cert.pem / key.pem 的路径。
func writeCert(t *testing.T, dir, name string, spec certSpec) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if !spec.cnOnly {
		tmpl.DNSNames = spec.dnsNames
		tmpl.IPAddresses = spec.ips
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, name+".pem")
	keyPath := filepath.Join(dir, name+"-key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// freeAddr 取一个当前空闲的回环地址（测试随即在同一地址监听）。
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

// writeConfig 生成配置文件并解析，返回配置与文件路径。
func writeConfig(t *testing.T, dir, listen string, tls *config.TLSConfig) (*config.Config, string) {
	t.Helper()
	tlsBlock := ""
	if tls != nil {
		tlsBlock = fmt.Sprintf("  tls:\n    cert_file: '%s'\n    key_file: '%s'\n", tls.CertFile, tls.KeyFile)
	}
	yaml := fmt.Sprintf(`
server:
  listen: '%s'
  auth:
    mode: none
%supstream:
  url: https://registry.example.com
  auth:
    mode: passthrough
upload:
  chunk_bytes: 1024
  max_request_bytes: 2048
  max_concurrent: 1
  max_sessions: 2
log:
  level: error
  format: text
`, listen, tlsBlock)
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("配置加载失败: %v\n%s", err, yaml)
	}
	return cfg, path
}

// startServer 按与正式入口相同的方式构造并启动服务，监听 cfg.Server.Listen。
func startServer(t *testing.T, cfg *config.Config) {
	t.Helper()
	srv, err := proxy.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	hs, err := newHTTPServer(cfg, srv.Handler())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		if hs.TLSConfig != nil {
			_ = hs.ServeTLS(ln, "", "")
			return
		}
		_ = hs.Serve(ln)
	}()
	t.Cleanup(func() { _ = hs.Close() })
}

// TestProbePlainHTTP：明文部署下健康检查直接请求 http://<addr>/readyz。
func TestProbePlainHTTP(t *testing.T) {
	dir := t.TempDir()
	cfg, path := writeConfig(t, dir, freeAddr(t), nil)
	startServer(t, cfg)
	if err := probe(cfg); err != nil {
		t.Fatalf("明文部署的健康检查应成功: %v", err)
	}
	// 与容器 HEALTHCHECK 完全一致的入口：从配置文件读取监听方式。
	if err := doHealthcheck(path); err != nil {
		t.Fatalf("--healthcheck 应成功: %v", err)
	}
}

// TestProbeMatchesTLSListener：服务端启用 TLS 后，探针必须走 HTTPS 并通过证书校验。
// 修复前探针固定使用 http://，正常工作的 TLS 实例会被判为不健康。
func TestProbeMatchesTLSListener(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeCert(t, dir, "server", certSpec{
		dnsNames: []string{"ocichunk.internal"},
		ips:      []net.IP{net.ParseIP("127.0.0.1")},
	})
	cfg, path := writeConfig(t, dir, freeAddr(t), &config.TLSConfig{CertFile: cert, KeyFile: key})
	startServer(t, cfg)

	if err := probe(cfg); err != nil {
		t.Fatalf("TLS 部署的健康检查应成功: %v", err)
	}
	if err := doHealthcheck(path); err != nil {
		t.Fatalf("--healthcheck 应成功: %v", err)
	}
}

// TestProbeTLSWithDNSSANOnly：证书只含 DNS SAN（不含 127.0.0.1）时同样可校验：
// 探针以证书自身的名字作为校验名。
func TestProbeTLSWithDNSSANOnly(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeCert(t, dir, "dns-only", certSpec{dnsNames: []string{"ocichunk.internal", "alt.internal"}})
	cfg, _ := writeConfig(t, dir, freeAddr(t), &config.TLSConfig{CertFile: cert, KeyFile: key})
	startServer(t, cfg)
	if err := probe(cfg); err != nil {
		t.Fatalf("仅 DNS SAN 的证书应可校验: %v", err)
	}
}

// TestProbeTLSRejectsUntrustedCert：探针信任的是配置文件里的证书；服务端出示另一张
// 证书时握手必须失败，证明没有关闭证书校验。
func TestProbeTLSRejectsUntrustedCert(t *testing.T) {
	dir := t.TempDir()
	servedCert, servedKey := writeCert(t, dir, "served", certSpec{dnsNames: []string{"ocichunk.internal"}})
	addr := freeAddr(t)
	served, _ := writeConfig(t, dir, addr, &config.TLSConfig{CertFile: servedCert, KeyFile: servedKey})
	startServer(t, served)

	otherCert, otherKey := writeCert(t, dir, "other", certSpec{dnsNames: []string{"other.internal"}})
	// 与服务端同域名、却是另一张证书：仅靠名字匹配不应通过。
	forgedCert, forgedKey := writeCert(t, dir, "forged", certSpec{dnsNames: []string{"ocichunk.internal"}})
	for _, tc := range []struct {
		name string
		tls  *config.TLSConfig
	}{
		{"信任无关证书", &config.TLSConfig{CertFile: otherCert, KeyFile: otherKey}},
		{"信任同名但不同的证书", &config.TLSConfig{CertFile: forgedCert, KeyFile: forgedKey}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := writeConfig(t, t.TempDir(), addr, tc.tls)
			if err := probe(cfg); err == nil {
				t.Fatal("服务端证书不在信任锚内时健康检查必须失败")
			}
		})
	}
}

// TestProbeTLSLegacyCertRejected：证书不含 SAN 时无法做名字校验，必须明确报错，
// 而不是退回到关闭校验。
func TestProbeTLSLegacyCertRejected(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeCert(t, dir, "legacy", certSpec{cnOnly: true})
	cfg, _ := writeConfig(t, dir, freeAddr(t), &config.TLSConfig{CertFile: cert, KeyFile: key})
	startServer(t, cfg)
	err := probe(cfg)
	if err == nil {
		t.Fatal("不含 SAN 的证书应使健康检查明确失败")
	}
	if !strings.Contains(err.Error(), "SAN") {
		t.Fatalf("错误信息应指明证书缺少 SAN，实际: %v", err)
	}
}

// TestPlainProbeFailsAgainstTLSListener：说明探针协议必须与监听一致——
// 用明文 HTTP 探测 TLS 监听会失败（这正是修复前 HEALTHCHECK 的行为）。
func TestPlainProbeFailsAgainstTLSListener(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeCert(t, dir, "server", certSpec{dnsNames: []string{"ocichunk.internal"}})
	addr := freeAddr(t)
	tlsCfg, _ := writeConfig(t, dir, addr, &config.TLSConfig{CertFile: cert, KeyFile: key})
	startServer(t, tlsCfg)

	plain, _ := writeConfig(t, t.TempDir(), addr, nil)
	if err := probe(plain); err == nil {
		t.Fatal("明文探针不应能通过 TLS 监听")
	}
}

// TestProbeDetectsStoppedServer：探针必须真的反映服务状态，而不是恒返回成功。
func TestProbeDetectsStoppedServer(t *testing.T) {
	dir := t.TempDir()
	cfg, _ := writeConfig(t, dir, freeAddr(t), nil)
	if err := probe(cfg); err == nil {
		t.Fatal("服务未启动时健康检查必须失败")
	}
}

// TestNewHTTPServerFailsFastOnBadCert：证书无法加载时必须在监听之前返回错误，
// 不能等到后台协程里才失败。配置加载阶段已会拒绝「文件不存在」，这里用
// 文件存在但内容不是私钥的情况覆盖加载函数本身。
func TestNewHTTPServerFailsFastOnBadCert(t *testing.T) {
	dir := t.TempDir()
	cert, _ := writeCert(t, dir, "server", certSpec{dnsNames: []string{"ocichunk.internal"}})
	badKey := filepath.Join(dir, "not-a-key.pem")
	if err := os.WriteFile(badKey, []byte("this is not a private key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _ := writeConfig(t, dir, freeAddr(t), &config.TLSConfig{CertFile: cert, KeyFile: badKey})
	if _, err := newHTTPServer(cfg, http.NotFoundHandler()); err == nil {
		t.Fatal("私钥无法解析时构造服务必须失败")
	}

	// 私钥文件缺失同样在构造阶段失败（不依赖配置加载的文件检查）。
	cfg.Server.TLS.KeyFile = filepath.Join(dir, "missing-key.pem")
	if _, err := newHTTPServer(cfg, http.NotFoundHandler()); err == nil {
		t.Fatal("私钥缺失时构造服务必须失败")
	}
	// 健康检查与主监听共用同一份加载逻辑，错误一致地上报。
	if err := probe(cfg); err == nil {
		t.Fatal("私钥缺失时健康检查必须失败")
	}
}

// TestProbeTLSConfigDoesNotDisableVerification：健康检查的 TLS 配置必须保留标准校验：
// 不设置 InsecureSkipVerify，指定信任锚、证书自身的校验名以及最低 TLS 版本。
func TestProbeTLSConfigDoesNotDisableVerification(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeCert(t, dir, "server", certSpec{dnsNames: []string{"ocichunk.internal"}})
	cfg, _ := writeConfig(t, dir, freeAddr(t), &config.TLSConfig{CertFile: cert, KeyFile: key})
	tlsCfg, err := probeTLSConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg.InsecureSkipVerify {
		t.Fatal("健康检查不得关闭证书校验")
	}
	if tlsCfg.RootCAs == nil {
		t.Fatal("健康检查必须设置信任锚")
	}
	if tlsCfg.ServerName != "ocichunk.internal" || tlsCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("校验名或 TLS 版本错误: name=%q minVersion=%#x", tlsCfg.ServerName, tlsCfg.MinVersion)
	}
}
