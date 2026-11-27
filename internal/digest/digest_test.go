package digest

import (
	"testing"
)

func TestParseDigest(t *testing.T) {
	valid := []string{
		"sha256:" + repeat('a', 64),
		"sha512:" + repeat('b', 128),
	}
	for _, s := range valid {
		if _, err := Parse(s); err != nil {
			t.Fatalf("%q 应合法: %v", s, err)
		}
	}
	invalid := []string{
		"",
		"sha256",
		"sha256:",
		"sha256:" + repeat('a', 63),
		"sha256:" + repeat('A', 64),
		"md5:" + repeat('a', 32),
		"sha256:" + repeat('g', 64),
		"sha256:../etc/passwd",
		"sha256: " + repeat('a', 64),
		"sha256:" + repeat('a', 64) + "extra",
	}
	for _, s := range invalid {
		if _, err := Parse(s); err == nil {
			t.Fatalf("%q 应非法", s)
		}
	}
}

func TestParseContentRange(t *testing.T) {
	cases := []struct {
		in      string
		start   int64
		end     int64
		wantErr bool
	}{
		{"0-1023", 0, 1023, false},
		{"1024-2047", 1024, 2047, false},
		{"bytes 0-99/200", 0, 99, false},
		{"0-0", 0, 0, false},
		{"10-9", 0, 0, true},
		{"", 0, 0, true},
		{"abc", 0, 0, true},
		{"-1-5", 0, 0, true},
	}
	for _, c := range cases {
		r, err := ParseContentRange(c.in)
		if c.wantErr {
			if err == nil {
				t.Fatalf("%q 应报错", c.in)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%q 解析失败: %v", c.in, err)
		}
		if r.Start != c.start || r.End != c.end {
			t.Fatalf("%q 解析为 %+v", c.in, r)
		}
	}
}

func TestParseRangeHeader(t *testing.T) {
	if _, err := ParseRangeHeader("0-0"); err != nil {
		t.Fatalf("0-0 应可解析: %v", err)
	}
	if _, err := ParseRangeHeader("1-5"); err == nil {
		t.Fatal("上传进度 Range 必须以 0 开始")
	}
	if _, err := ParseRangeHeader("bytes=0-99"); err == nil {
		t.Fatal("不应接受 bytes= 形式")
	}
	if _, err := ParseRangeHeader(""); err == nil {
		t.Fatal("空值应报错")
	}
}

func FuzzParseDigest(f *testing.F) {
	f.Add("sha256:" + repeat('a', 64))
	f.Add("sha512:" + repeat('b', 128))
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		d, err := Parse(s)
		if err != nil {
			return
		}
		// 通过解析的值重新序列化必须等价。
		if d.String() != s {
			t.Fatalf("往返不一致: %q -> %q", s, d.String())
		}
	})
}

func FuzzParseContentRange(f *testing.F) {
	f.Add("0-1023")
	f.Add("bytes 0-99/200")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseContentRange(s)
		if err != nil {
			return
		}
		if r.End < r.Start {
			t.Fatalf("解析出不合法区间: %+v", r)
		}
	})
}

func repeat(c byte, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = c
	}
	return string(b)
}
