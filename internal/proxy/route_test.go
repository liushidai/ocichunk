package proxy

import (
	"net/http"
	"testing"

	"github.com/liushidai/ocichunk/internal/digest"
)

func TestParseRoute(t *testing.T) {
	dgst := "sha256:" + repeat('a', 64)
	cases := []struct {
		name    string
		method  string
		path    string
		kind    string
		wantErr bool
	}{
		{"base", http.MethodGet, "/v2/", "base", false},
		{"upload create", http.MethodPost, "/v2/backend/blobs/uploads/", "blob-upload", false},
		{"upload patch", http.MethodPatch, "/v2/backend/blobs/uploads/abc-123", "blob-upload", false},
		{"upload put", http.MethodPut, "/v2/backend/blobs/uploads/abc-123", "blob-upload", false},
		{"upload status", http.MethodGet, "/v2/backend/blobs/uploads/abc-123", "blob-upload", false},
		{"upload cancel", http.MethodDelete, "/v2/backend/blobs/uploads/abc-123", "blob-upload", false},
		{"blob get", http.MethodGet, "/v2/backend/blobs/" + dgst, "blob-get", false},
		{"blob head", http.MethodHead, "/v2/backend/blobs/" + dgst, "blob-head", false},
		{"manifest tag", http.MethodGet, "/v2/backend/manifests/latest", "manifest", false},
		{"manifest digest", http.MethodPut, "/v2/backend/manifests/" + dgst, "manifest", false},
		{"tags", http.MethodGet, "/v2/backend/tags/list", "tags", false},
		{"referrers", http.MethodGet, "/v2/backend/referrers/" + dgst, "referrers", false},
		{"nested repo", http.MethodPost, "/v2/org/team/backend/blobs/uploads/", "blob-upload", false},
		{"bad method", http.MethodDelete, "/v2/backend/blobs/uploads/", "", true},
		{"delete tags", http.MethodDelete, "/v2/backend/tags/list", "", true},
		{"path traversal", http.MethodGet, "/v2/../etc/blobs/" + dgst, "", true},
		{"uppercase repo", http.MethodGet, "/v2/Backend/blobs/" + dgst, "", true},
		{"bad digest", http.MethodGet, "/v2/backend/blobs/notadigest", "", true},
		{"unclassified write", http.MethodPut, "/v2/backend/unknown", "", true},
		{"post base", http.MethodPost, "/v2/", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := ParseRoute(c.method, c.path)
			if (err != nil) != c.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, c.wantErr)
			}
			if err != nil {
				return
			}
			if string(r.Kind) != c.kind {
				t.Fatalf("kind=%q want=%q", r.Kind, c.kind)
			}
		})
	}
}

func TestParseRouteUploadIDPreserved(t *testing.T) {
	r, err := ParseRoute(http.MethodPatch, "/v2/backend/blobs/uploads/sess-1")
	if err != nil {
		t.Fatal(err)
	}
	if r.UploadID != "sess-1" {
		t.Fatalf("UploadID=%q", r.UploadID)
	}
	if r.Repo != "backend" {
		t.Fatalf("Repo=%q", r.Repo)
	}
}

func TestParseRouteNestedRepo(t *testing.T) {
	r, err := ParseRoute(http.MethodPatch, "/v2/org/team/app/blobs/uploads/x1")
	if err != nil {
		t.Fatal(err)
	}
	if r.Repo != "org/team/app" {
		t.Fatalf("Repo=%q", r.Repo)
	}
}

func TestParseRouteManifestDigestValidated(t *testing.T) {
	r, err := ParseRoute(http.MethodGet, "/v2/backend/manifests/sha256:"+repeat('b', 64))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := digest.Parse(r.Digest.String()); err != nil {
		t.Fatalf("digest 未解析: %v", err)
	}
}

func TestValidateTag(t *testing.T) {
	valid := []string{"latest", "v1.0.0", "a_b-c.d", "A1"}
	for _, s := range valid {
		if err := validateTag(s); err != nil {
			t.Fatalf("%q 应合法: %v", s, err)
		}
	}
	invalid := []string{"", "-bad", ".bad", "_bad", "has space", "has/slash", "./..", repeat('a', 129)}
	for _, s := range invalid {
		if err := validateTag(s); err == nil {
			t.Fatalf("%q 应非法", s)
		}
	}
}

func FuzzParseRoute(f *testing.F) {
	f.Add(http.MethodGet, "/v2/")
	f.Add(http.MethodPost, "/v2/backend/blobs/uploads/")
	f.Add(http.MethodPatch, "/v2/backend/blobs/uploads/id")
	f.Add(http.MethodGet, "/v2/../secret")
	f.Fuzz(func(t *testing.T, method, path string) {
		r, err := ParseRoute(method, path)
		if err != nil {
			return
		}
		// 通过解析的路径不能包含危险片段。
		if r.Repo != "" {
			if containsDotDot(r.Repo) || len(r.Repo) > 255 {
				t.Fatalf("危险仓库名: %q", r.Repo)
			}
		}
	})
}

func containsDotDot(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '.' && s[i+1] == '.' {
			return true
		}
	}
	return false
}

func repeat(c byte, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = c
	}
	return string(b)
}

func TestUnclassifiedReadDoesNotProxyArbitraryPaths(t *testing.T) {
	cases := []string{
		"/v2/backend/_catalog",
		"/v2/backend/unknown/thing",
	}
	for _, p := range cases {
		r, err := ParseRoute(http.MethodGet, p)
		if err != nil {
			continue // 拒绝也是安全的
		}
		if r.Kind != "other-read" {
			t.Fatalf("%q 分类错误: %q", p, r.Kind)
		}
		// 未分类读只能映射到 /v2/<合法仓库>/... 下，且路径必须与原始路径一致。
		if r.RepoPath != p {
			t.Fatalf("RepoPath 被改写: %q -> %q", p, r.RepoPath)
		}
	}
}
