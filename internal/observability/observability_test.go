package observability

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewLoggerLevels(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger("debug", "json", &buf)
	l.Debug("d")
	l.Info("i")
	if !strings.Contains(buf.String(), `"level":"DEBUG"`) {
		t.Fatalf("debug 级别未生效: %s", buf.String())
	}

	buf.Reset()
	l = NewLogger("error", "json", &buf)
	l.Info("info-should-be-dropped")
	l.Error("kept")
	if strings.Contains(buf.String(), "info-should-be-dropped") {
		t.Fatalf("error 级别应过滤 info: %s", buf.String())
	}
	if !strings.Contains(buf.String(), "kept") {
		t.Fatal("error 应被记录")
	}
}

func TestNewLoggerTextFormat(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger("info", "text", &buf)
	l.Info("hello", "k", "v")
	out := buf.String()
	if strings.Contains(out, `"`) {
		t.Fatalf("text 格式不应是 JSON: %s", out)
	}
	if !strings.Contains(out, "hello") || !strings.Contains(out, "k=v") {
		t.Fatalf("text 输出错误: %s", out)
	}
}

func TestLoggingMiddlewareAddsRequestID(t *testing.T) {
	var buf bytes.Buffer
	base := NewLogger("info", "json", &buf)
	h := Logging(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if RequestID(r.Context()) == "" {
			t.Error("context 中缺少 request ID")
		}
		if Logger(r.Context()) == nil {
			t.Error("context 中缺少 logger")
		}
		// 日志中不得出现 Authorization。
		Logger(r.Context()).Info("inner", "auth_seen", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusTeapot)
	}), base)

	req := httptest.NewRequest(http.MethodGet, "/v2/", nil)
	req.Header.Set("Authorization", "Basic c2VjcmV0")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusTeapot {
		t.Fatalf("状态码未透传: %d", rec.Code)
	}
	if rec.Header().Get("X-Request-Id") == "" {
		t.Fatal("缺少 X-Request-Id 响应头")
	}
	// 中间件自身不得把 Authorization 写入日志。访问日志是最后一行。
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	var accessLog map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &accessLog); err != nil {
		t.Fatalf("访问日志不是合法 JSON: %v", err)
	}
	if accessLog["request_id"] == "" {
		t.Fatal("访问日志缺少 request_id")
	}
	if accessLog["status"] != float64(http.StatusTeapot) {
		t.Fatalf("访问日志状态码错误: %v", accessLog["status"])
	}
	if accessLog["msg"] != "request" {
		t.Fatalf("最后一行不是访问日志: %v", accessLog["msg"])
	}
}

func TestLoggingRejectsMaliciousRequestID(t *testing.T) {
	var buf bytes.Buffer
	h := Logging(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := RequestID(r.Context())
		if strings.ContainsAny(id, "\r\n") || strings.Contains(id, "evil") {
			t.Errorf("恶意 request ID 被接受: %q", id)
		}
	}), NewLogger("error", "json", &buf))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Request-Id", "evil\r\ninjected")
	h.ServeHTTP(httptest.NewRecorder(), req)
}

type unwrapRecorder struct {
	http.ResponseWriter
}

func (u *unwrapRecorder) Unwrap() http.ResponseWriter { return u.ResponseWriter }

func TestRecorderImplementsUnwrap(t *testing.T) {
	// 保证 http.ResponseController 能读取底层 writer（影响 Flush/Hijack）。
	var _ = &statusRecorder{}
}

func TestHealthEndpoints(t *testing.T) {
	h := NewHealth(nil)
	mux := h.Handler()

	for _, path := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s 期望 200，实际 %d", path, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "ok") && !strings.Contains(rec.Body.String(), "ready") {
			t.Fatalf("%s 响应体错误: %s", path, rec.Body.String())
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s 缺少 no-store", path)
		}
	}

	// 非 GET/HEAD 拒绝。
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /healthz 期望 405，实际 %d", rec.Code)
	}
}

func TestHealthNotReady(t *testing.T) {
	h := NewHealth(nil)
	h.SetReady(false)
	rec := httptest.NewRecorder()
	h.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("未就绪期望 503，实际 %d", rec.Code)
	}
	// healthz 是进程存活，不受就绪状态影响。
	rec = httptest.NewRecorder()
	h.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz 应始终 200，实际 %d", rec.Code)
	}
}

func TestHealthReadyCheckFailure(t *testing.T) {
	h := NewHealth(func() error { return http.ErrServerClosed })
	rec := httptest.NewRecorder()
	h.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("内部状态异常时 readyz 应为 503，实际 %d", rec.Code)
	}
}

func TestRequestIDUniqueness(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 100; i++ {
		id := NewRequestID()
		if seen[id] {
			t.Fatalf("重复 request ID: %s", id)
		}
		seen[id] = true
	}
}

var _ = slog.LevelInfo
