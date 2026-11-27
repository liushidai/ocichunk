package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/liushidai/ocichunk/internal/config"
	"github.com/liushidai/ocichunk/internal/upload"
)

// TestCheckClientOffsetValidatesDeclaredLength（复审问题 7）：声明了 Content-Range 时，
// checkClientOffset 必须返回声明长度；起点不符或解析失败时返回错误。
func TestCheckClientOffsetValidatesDeclaredLength(t *testing.T) {
	cases := []struct {
		name      string
		header    string
		confirmed int64
		wantLen   int64
		wantErr   bool
	}{
		{"无 Content-Range", "", 10, -1, false},
		{"区间与起点一致", "0-9", 0, 10, false},
		{"非零起点一致", "10-19", 10, 10, false},
		{"起点不符", "5-14", 10, -1, true},
		{"非法区间", "abc", 0, -1, true},
		{"end 小于 start", "9-8", 0, -1, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPatch, "/v2/repo/blobs/uploads/x", nil)
			if c.header != "" {
				r.Header.Set("Content-Range", c.header)
			}
			got, err := checkClientOffset(r, c.confirmed)
			if c.wantErr {
				if err == nil {
					t.Fatalf("期望错误，实际长度 %d", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("期望成功，实际错误 %v", err)
			}
			if got != c.wantLen {
				t.Fatalf("声明长度期望 %d，实际 %d", c.wantLen, got)
			}
		})
	}
}

// TestUploadBodyEnforcesDeclaredLength（复审问题 7）：uploadBody 必须让请求体长度与声明的
// Content-Range 区间长度一致：已知长度不符直接拒绝，未知长度以声明长度为准。
func TestUploadBodyEnforcesDeclaredLength(t *testing.T) {
	body := bytes.Repeat([]byte("a"), 20)

	t.Run("无声明长度原样返回", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPatch, "/v2/repo/blobs/uploads/x", bytes.NewReader(body[:5]))
		r.ContentLength = 5
		rd, n, err := uploadBody(r, -1)
		if err != nil {
			t.Fatalf("不应报错: %v", err)
		}
		if n != 5 {
			t.Fatalf("长度期望 5，实际 %d", n)
		}
		got, _ := io.ReadAll(rd)
		if !bytes.Equal(got, body[:5]) {
			t.Fatalf("请求体被改动: %d 字节", len(got))
		}
	})

	t.Run("已知长度与声明不符", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPatch, "/v2/repo/blobs/uploads/x", bytes.NewReader(body[:3]))
		r.ContentLength = 3
		if _, _, err := uploadBody(r, 10); err == nil {
			t.Fatal("声明 10 字节但请求体 3 字节必须拒绝")
		}
	})

	t.Run("已知长度与声明一致", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPatch, "/v2/repo/blobs/uploads/x", bytes.NewReader(body[:10]))
		r.ContentLength = 10
		rd, n, err := uploadBody(r, 10)
		if err != nil {
			t.Fatalf("不应报错: %v", err)
		}
		if n != 10 {
			t.Fatalf("长度期望 10，实际 %d", n)
		}
		got, _ := io.ReadAll(rd)
		if len(got) != 10 {
			t.Fatalf("应读到 10 字节，实际 %d", len(got))
		}
	})

	t.Run("未知长度以声明为准", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPatch, "/v2/repo/blobs/uploads/x", bytes.NewReader(body))
		r.ContentLength = -1
		rd, n, err := uploadBody(r, 10)
		if err != nil {
			t.Fatalf("不应报错: %v", err)
		}
		if n != 10 {
			t.Fatalf("长度期望 10，实际 %d", n)
		}
		got, _ := io.ReadAll(rd)
		if len(got) != 10 {
			t.Fatalf("多余部分应被忽略，实际读到 %d 字节", len(got))
		}
	})
}

// newTestServer 构造一个不含本地认证的最小服务器，用于错误映射测试。
func newTestServer(t *testing.T) *Server {
	t.Helper()
	srv, err := New(baseServerConfig(config.AuthModeNone, config.AuthModePassthrough), testLogger())
	if err != nil {
		t.Fatalf("构造服务器失败: %v", err)
	}
	t.Cleanup(srv.Close)
	return srv
}

// TestWriteStreamErrorAuthMapping（复审问题 12）：上游认证错误的映射必须区分 401/403，
// 并把可转告客户端的 Basic 质询带出去。
func TestWriteStreamErrorAuthMapping(t *testing.T) {
	srv := newTestServer(t)

	cases := []struct {
		name        string
		ue          *upload.UpstreamError
		wantStatus  int
		wantCode    string
		wantChalPtr bool
		wantChal    string
	}{
		{
			name:        "401 带 Basic 质询原样转告",
			ue:          &upload.UpstreamError{Kind: upload.ErrKindAuth, Status: http.StatusUnauthorized, Code: "UNAUTHORIZED", Message: "auth", Challenge: `Basic realm="zot"`},
			wantStatus:  http.StatusUnauthorized,
			wantCode:    "UNAUTHORIZED",
			wantChalPtr: true,
			wantChal:    `Basic realm="zot"`,
		},
		{
			name:       "401 无质询且无本地认证",
			ue:         &upload.UpstreamError{Kind: upload.ErrKindAuth, Status: http.StatusUnauthorized, Code: "UNAUTHORIZED", Message: "auth"},
			wantStatus: http.StatusUnauthorized,
			wantCode:   "UNAUTHORIZED",
		},
		{
			name:       "403 映射为 DENIED",
			ue:         &upload.UpstreamError{Kind: upload.ErrKindAuth, Status: http.StatusForbidden, Code: "UNAUTHORIZED", Message: "denied"},
			wantStatus: http.StatusForbidden,
			wantCode:   "DENIED",
		},
		{
			name:       "Bearer 不支持仍为 401 且不透传质询",
			ue:         &upload.UpstreamError{Kind: upload.ErrKindAuth, Status: http.StatusUnauthorized, Code: "UNSUPPORTED_AUTH_SCHEME", Message: "上游要求 Bearer 认证，ocichunk 1.0 不支持该模式"},
			wantStatus: http.StatusUnauthorized,
			wantCode:   "UNSUPPORTED_AUTH_SCHEME",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			srv.writeStreamError(rec, c.ue)
			if rec.Code != c.wantStatus {
				t.Fatalf("状态期望 %d，实际 %d: %s", c.wantStatus, rec.Code, rec.Body.String())
			}
			if !bytes.Contains(rec.Body.Bytes(), []byte(`"code":"`+c.wantCode+`"`)) {
				t.Fatalf("错误码期望 %s，实际 %s", c.wantCode, rec.Body.String())
			}
			chal := rec.Header().Get("WWW-Authenticate")
			if c.wantChalPtr {
				if chal != c.wantChal {
					t.Fatalf("质询期望 %q，实际 %q", c.wantChal, chal)
				}
			}
			if bytes.Contains(bytes.ToLower(rec.Body.Bytes()), []byte("bearer realm")) {
				t.Fatalf("不得回显 Bearer 质询: %s", rec.Body.String())
			}
		})
	}
}
