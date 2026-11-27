package integration

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

// 本文件覆盖上传状态查询时本地记录与上游进度的协调。

// statusRangeHook 让上传状态查询（GET <upload-location>）由上游返回指定的 Range，
// 用于模拟「上游进度与本地记录不一致」。
func statusRangeHook(rangeHeader string) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, req *http.Request) bool {
		if req.Method == http.MethodGet && strings.Contains(req.URL.Path, "/blobs/uploads/") {
			w.Header().Set("Range", rangeHeader)
			w.WriteHeader(http.StatusNoContent)
			return true
		}
		return false
	}
}

// TestReview2StatusRejectsUpstreamRegression：上游报告的进度小于本地记录时，
// 必须明确报错并让会话失败，不得返回旧的 Range 把客户端引导到错误位置续传。
func TestReview2StatusRejectsUpstreamRegression(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 8)
	loc := createSession(t, env, "status")

	resp := env.do(http.MethodPatch, loc, data, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted || resp.Header.Get("Range") != "0-7" {
		t.Fatalf("PATCH 期望 202 / 0-7，实际 %d / %q", resp.StatusCode, resp.Header.Get("Range"))
	}
	id := loc[strings.LastIndex(loc, "/")+1:]

	// 上游回退到 0-3（只确认了 4 字节）。
	env.upstream.Hook = statusRangeHook("0-3")
	resp = env.do(http.MethodGet, loc, nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("上游进度回退期望 416，实际 %d: %s", resp.StatusCode, body)
	}
	if !bytes.Contains(body, []byte(`"code":"BLOB_UPLOAD_INVALID"`)) {
		t.Fatalf("应返回 BLOB_UPLOAD_INVALID: %s", body)
	}
	// 不得把过时的进度当作真实进度返回。
	if got := resp.Header.Get("Range"); got != "" {
		t.Fatalf("进度冲突时不得返回 Range，实际 %q", got)
	}
	// 会话已不可信：必须被移除，客户端重新上传。
	if _, ok := env.server.Sessions().Lookup(id); ok {
		t.Fatal("进度冲突后会话必须失败并移除")
	}

	// 之后对该会话的任何请求都是 404。
	env.upstream.Hook = nil
	resp = env.do(http.MethodGet, loc, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("已移除的会话期望 404，实际 %d", resp.StatusCode)
	}
}

// TestReview2StatusAcceptsUpstreamProgress：上游进度领先本地记录（例如此前某次 PATCH
// 已写入但响应丢失）时，状态查询必须采用上游的真实进度。
func TestReview2StatusAcceptsUpstreamProgress(t *testing.T) {
	env := newEnv(t, defaultOptions())
	data := randomBytes(t, 16)
	loc := createSession(t, env, "status")

	resp := env.do(http.MethodPatch, loc, data[:8], nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH 期望 202，实际 %d", resp.StatusCode)
	}

	// 上游实际已有 16 字节。
	env.upstream.Hook = statusRangeHook("0-15")
	resp = env.do(http.MethodGet, loc, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("状态查询期望 204，实际 %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Range"); got != "0-15" {
		t.Fatalf("应采用上游的真实进度 0-15，实际 %q", got)
	}
}

// TestReview2StatusKeepsConsistentAmbiguousRange：上游对「恰好 1 字节」的会话返回 0-0，
// 与本地记录一致，状态查询必须正常返回而不是报进度冲突。
func TestReview2StatusKeepsConsistentAmbiguousRange(t *testing.T) {
	env := newEnv(t, defaultOptions())
	loc := createSession(t, env, "status")

	resp := env.do(http.MethodPatch, loc, []byte{0x7f}, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("1 字节 PATCH 期望 202，实际 %d", resp.StatusCode)
	}

	env.upstream.Hook = statusRangeHook("0-0")
	resp = env.do(http.MethodGet, loc, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("本地 1 字节时上游 0-0 不应冲突，实际 %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Range"); got != "0-0" {
		t.Fatalf("Range 期望 0-0，实际 %q", got)
	}

	// 会话仍然可用：续传并完成。
	rest := randomBytes(t, 100)
	dgst := digestOf(append([]byte{0x7f}, rest...))
	env.upstream.Hook = nil
	resp = env.do(http.MethodPatch, loc, rest, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("续传 PATCH 期望 202，实际 %d", resp.StatusCode)
	}
	resp = env.do(http.MethodPut, loc+"?digest="+dgst, nil, nil)
	readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT 期望 201，实际 %d", resp.StatusCode)
	}
}
