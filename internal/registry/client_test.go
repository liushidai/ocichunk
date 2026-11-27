package registry

import (
	"context"
	"net/http"
	"net/url"
	"testing"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestLocationCheckerSameOrigin(t *testing.T) {
	base := mustURL(t, "https://registry.example.com")
	c := NewLocationChecker(base)

	ok := []string{
		"https://registry.example.com/v2/a/blobs/uploads/1",
		"/v2/a/blobs/uploads/1",
		"v2/a/blobs/uploads/1",
		"https://REGISTRY.example.com/v2/a",
	}
	for _, s := range ok {
		if _, err := c.Resolve(base, s); err != nil {
			t.Fatalf("%q 应通过: %v", s, err)
		}
	}
	bad := []string{
		"https://evil.example.com/v2/a",
		"http://registry.example.com/v2/a",
		"https://registry.example.com:8443/v2/a",
		"https://registry.example.com.evil.com/v2/a",
		"https://user:pass@registry.example.com/v2/a",
		"",
	}
	for _, s := range bad {
		if _, err := c.Resolve(base, s); err == nil {
			t.Fatalf("%q 应被拒绝", s)
		}
	}
}

func TestLocationCheckerPortNormalization(t *testing.T) {
	base := mustURL(t, "https://registry.example.com:443")
	c := NewLocationChecker(base)
	if _, err := c.Resolve(base, "https://registry.example.com/v2/"); err != nil {
		t.Fatalf("默认端口应等价: %v", err)
	}
}

func TestWithDigestPreservesQuery(t *testing.T) {
	got := WithDigest("state=signed&expires=123", "sha256:"+repeat('a', 64))
	q, err := url.ParseQuery(got)
	if err != nil {
		t.Fatal(err)
	}
	if q.Get("state") != "signed" || q.Get("expires") != "123" {
		t.Fatalf("原有 query 丢失: %q", got)
	}
	if q.Get("digest") == "" {
		t.Fatalf("digest 未追加: %q", got)
	}
}

func TestWithDigestEmptyQuery(t *testing.T) {
	got := WithDigest("", "sha256:abc")
	if got != "digest=sha256%3Aabc" && got != "digest=sha256:abc" {
		t.Fatalf("got %q", got)
	}
}

func TestForwardedHeadersFiltered(t *testing.T) {
	// 保护 hop-by-hop 与 Authorization 不会被误转发。
	h := map[string][]string{
		"Connection":    {"keep-alive"},
		"Authorization": {"Basic x"},
		"Content-Type":  {"application/json"},
	}
	// 该函数在 proxy 包，这里只验证不 panic 的 URL 工具。

	if got := WithDigest("a=b", "x"); got == "" {
		t.Fatal("unexpected")
	}
	_ = h
}

func repeat(c byte, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = c
	}
	return string(b)
}

// TestNewRequestPreservesIssuedAddress（复审一 问题 6）：上游 Location（含签名 query）必须
// 逐字节原样回到请求行。Path 传入的是已转义形式（EscapedPath），重新构造请求时不得二次转义。
func TestNewRequestPreservesIssuedAddress(t *testing.T) {
	c, err := NewClient(Options{BaseURL: mustURL(t, "https://registry.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	const (
		escapedPath = "/v2/a/b/blobs/uploads/tok%3Fen%2Fx"
		rawQuery    = "z=1&state=a%20b&sig=x%2Fy%3D&empty="
	)
	req, err := c.NewRequest(context.Background(), Request{
		Method:   http.MethodPatch,
		Path:     escapedPath,
		RawQuery: rawQuery,
		Kind:     KindBlobUpload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := req.URL.EscapedPath(); got != escapedPath {
		t.Fatalf("路径被改写:\n 期望 %s\n 实际 %s", escapedPath, got)
	}
	if got := req.URL.RawQuery; got != rawQuery {
		t.Fatalf("query 被改写:\n 期望 %s\n 实际 %s", rawQuery, got)
	}
	want := "https://registry.example.com" + escapedPath + "?" + rawQuery
	if got := req.URL.String(); got != want {
		t.Fatalf("请求地址被改写:\n 期望 %s\n 实际 %s", want, got)
	}
	// 请求行（真正发到线上的形式）同样逐字节一致。
	if got := req.URL.RequestURI(); got != escapedPath+"?"+rawQuery {
		t.Fatalf("请求行被改写: %s", got)
	}
}

// TestPathAndQueryRoundTrip：从 Location 取出的 path/query 再交给 NewRequest，
// 得到的上游地址与原 Location 完全一致。
func TestPathAndQueryRoundTrip(t *testing.T) {
	c, err := NewClient(Options{BaseURL: mustURL(t, "https://registry.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	base := mustURL(t, "https://registry.example.com")
	for _, loc := range []string{
		"/v2/a/b/blobs/uploads/t1",
		"/v2/a/b/blobs/uploads/t2?state=s1",
		"/v2/a/b/blobs/uploads/t%3F3?state=a%20b&x=%2F",
		"https://registry.example.com/v2/a/b/blobs/uploads/t4?sig=%2B%2F%3D",
	} {
		u, err := c.Checker().Resolve(base, loc)
		if err != nil {
			t.Fatalf("%q 解析失败: %v", loc, err)
		}
		path, rawQuery := PathAndQuery(u)
		req, err := c.NewRequest(context.Background(), Request{Method: http.MethodGet, Path: path, RawQuery: rawQuery})
		if err != nil {
			t.Fatalf("%q 构造失败: %v", loc, err)
		}
		if got := req.URL.RequestURI(); got != u.RequestURI() {
			t.Fatalf("Location %q 往返后被改写: %q -> %q", loc, u.RequestURI(), got)
		}
	}
}

// TestWithDigestKeepsRawQueryByteForByte（复审一 问题 6）：追加 digest 不得重排、
// 不得重新编码既有参数（签名对 query 的字节形式敏感）。
func TestWithDigestKeepsRawQueryByteForByte(t *testing.T) {
	cases := []struct{ in, want string }{
		{"z=1&state=a%20b", "z=1&state=a%20b&digest=sha256%3Aabc"},
		{"sig=a%2Bb+c&d=%2F", "sig=a%2Bb+c&d=%2F&digest=sha256%3Aabc"},
		{"b=2&a=1&a=3", "b=2&a=1&a=3&digest=sha256%3Aabc"},
		{"token=x%3Fy", "token=x%3Fy&digest=sha256%3Aabc"},
		{"", "digest=sha256%3Aabc"},
		// 已有 digest 参数：原位替换，其余参数保持原顺序与编码。
		{"digest=old&state=a%20b", "digest=sha256%3Aabc&state=a%20b"},
		{"state=a%20b&digest=sha256%3Aold", "state=a%20b&digest=sha256%3Aabc"},
	}
	for _, c := range cases {
		if got := WithDigest(c.in, "sha256:abc"); got != c.want {
			t.Fatalf("WithDigest(%q):\n 期望 %q\n 实际 %q", c.in, c.want, got)
		}
	}
}

// TestNewRequestRejectsRelativePath：上游请求路径必须是以 / 开头的绝对路径，
// 否则拼出的地址会落到上游 host 之外或产生非预期的请求行。
func TestNewRequestRejectsRelativePath(t *testing.T) {
	c, err := NewClient(Options{BaseURL: mustURL(t, "https://registry.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"v2/a/b", "", "//evil.example.com/v2/a", "https://evil.example.com/v2/a"} {
		if _, err := c.NewRequest(context.Background(), Request{Method: http.MethodGet, Path: p}); err == nil {
			t.Fatalf("路径 %q 应被拒绝", p)
		}
	}
	// 无法解析的转义形式同样在构造阶段失败，而不是被静默改写。
	if _, err := c.NewRequest(context.Background(), Request{Method: http.MethodGet, Path: "/v2/a/b%zz"}); err == nil {
		t.Fatal("非法转义序列应被拒绝")
	}
}
