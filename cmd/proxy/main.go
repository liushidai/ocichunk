// Command proxy 是 OCIChunk 的入口。
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/liushidai/ocichunk/internal/config"
	"github.com/liushidai/ocichunk/internal/observability"
	"github.com/liushidai/ocichunk/internal/proxy"
	"github.com/liushidai/ocichunk/internal/version"
)

// probeTimeout 是健康检查单次请求的超时，与 Docker HEALTHCHECK 的 --timeout 5s 对齐。
const probeTimeout = 5 * time.Second

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "启动失败:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("ocichunk", flag.ContinueOnError)
	configPath := fs.String("config", "", "配置文件路径（必填）")
	showVersion := fs.Bool("version", false, "打印版本并退出")
	healthcheck := fs.Bool("healthcheck", false, "执行容器健康检查后退出")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Println(version.String())
		return nil
	}
	if *configPath == "" {
		return errors.New("必须通过 --config 指定配置文件")
	}

	if *healthcheck {
		return doHealthcheck(*configPath)
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	return serve(cfg, os.Stdout)
}

// serve 构造并启动 HTTP(S) 服务，阻塞直到收到退出信号、监听失败或服务返回错误。
func serve(cfg *config.Config, out io.Writer) error {
	log := observability.NewLogger(cfg.Log.Level, cfg.Log.Format, out)
	log.Info("ocichunk 启动", "version", version.Version, "config", cfg.Summary())

	srv, err := proxy.New(cfg, log)
	if err != nil {
		return err
	}
	defer srv.Close()

	httpServer, err := newHTTPServer(cfg, srv.Handler())
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", cfg.Server.Listen, err)
	}

	errCh := make(chan error, 1)
	go func() {
		if httpServer.TLSConfig != nil {
			errCh <- httpServer.ServeTLS(ln, "", "")
			return
		}
		errCh <- httpServer.Serve(ln)
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	select {
	case <-ctx.Done():
		log.Info("收到退出信号，开始优雅关闭")
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Warn("优雅关闭超时，强制退出", "error", err.Error())
		return err
	}
	log.Info("已关闭")
	return nil
}

// newHTTPServer 构造 http.Server。配置了服务端证书时在此同步加载 TLS：
// 证书错误在监听之前就返回，而不是在后台协程里失败。
func newHTTPServer(cfg *config.Config, handler http.Handler) (*http.Server, error) {
	s := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if cfg.Server.TLS.CertFile != "" {
		tlsCfg, err := loadServerTLS(cfg)
		if err != nil {
			return nil, err
		}
		s.TLSConfig = tlsCfg
	}
	return s, nil
}

// loadServerTLS 加载配置的服务端证书。主监听与健康检查共用，保证两者看到的是同一份配置。
func loadServerTLS(cfg *config.Config) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("加载 TLS 证书失败: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, nil
}

// doHealthcheck 由容器 HEALTHCHECK 调用，只探测本地 /readyz，不发起上游认证请求。
func doHealthcheck(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	return probe(cfg)
}

// probe 按监听协议探测本地 /readyz，保证正常工作的实例不会被误判为不健康：
//
//   - 明文 HTTP：直接请求 http://<addr>/readyz；
//   - 服务端 TLS：请求 https://<addr>/readyz，并把配置的服务端证书作为信任锚、
//     以证书自身的 SAN 作为校验名完成标准证书校验。这里不关闭校验：
//     探针只应连到「持有这张证书私钥」的本机实例，信任无关证书时握手会被拒绝。
func probe(cfg *config.Config) error {
	tlsEnabled := cfg.Server.TLS.CertFile != ""
	scheme, addr := config.ProbeTarget(cfg.Server.Listen, tlsEnabled)

	client := &http.Client{Timeout: probeTimeout}
	if tlsEnabled {
		tlsCfg, err := probeTLSConfig(cfg)
		if err != nil {
			return err
		}
		// 探针直连回环地址，不读取环境变量中的代理设置。
		client.Transport = &http.Transport{TLSClientConfig: tlsCfg}
	}
	resp, err := client.Get(scheme + "://" + addr + "/readyz")
	if err != nil {
		return fmt.Errorf("健康检查请求失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("健康检查返回 %d", resp.StatusCode)
	}
	return nil
}

// probeTLSConfig 构造健康检查用的 TLS 客户端配置：信任锚只包含配置文件中的证书链，
// 校验名取自服务端证书的 SAN（探针直连 127.0.0.1，而证书通常不包含该 IP）。
func probeTLSConfig(cfg *config.Config) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("加载 TLS 证书失败: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return nil, errors.New("TLS 证书文件不含证书")
	}
	pool := x509.NewCertPool()
	var leaf *x509.Certificate
	for i, der := range cert.Certificate {
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("解析 TLS 证书失败: %w", err)
		}
		pool.AddCert(parsed)
		if i == 0 {
			leaf = parsed
		}
	}
	serverName, err := config.ProbeServerName(leaf)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		ServerName: serverName,
	}, nil
}
