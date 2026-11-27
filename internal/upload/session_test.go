package upload

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/liushidai/ocichunk/internal/digest"
)

func parseDigestForTest(s string) (digest.Digest, error) { return digest.Parse(s) }

func TestParseUpstreamRange(t *testing.T) {
	cases := []struct {
		name          string
		header        string
		previous      int64
		sentLen       int64
		want          int64
		wantAmbiguous bool
		wantErr       bool
	}{
		{"完整确认", "0-99", 0, 100, 100, false, false},
		{"追加分片", "0-199", 100, 100, 200, false, false},
		{"缺失头", "", 50, 100, 50, true, false},
		{"空会话歧义", "0-0", 0, 100, 0, true, false},
		{"恰好1字节", "0-0", 0, 1, 1, false, false},
		{"回退", "0-9", 100, 100, 100, false, true},
		{"超出", "0-999", 0, 100, 0, false, true},
		{"非法", "garbage", 0, 100, 0, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n, amb, err := ParseUpstreamRange(c.header, c.previous, c.sentLen)
			if (err != nil) != c.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, c.wantErr)
			}
			if n != c.want {
				t.Fatalf("n=%d want=%d", n, c.want)
			}
			if amb != c.wantAmbiguous {
				t.Fatalf("ambiguous=%v want=%v", amb, c.wantAmbiguous)
			}
		})
	}
}

func TestParseUploadStatus(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		rangeHdr  string
		location  string
		confirmed int64
		ambiguous bool
		wantErr   bool
	}{
		{"空会话", http.StatusNoContent, "0-0", "/up/1", 0, true, false},
		{"有进度", http.StatusNoContent, "0-99", "/up/1", 100, false, false},
		{"无 Range", http.StatusNoContent, "", "/up/1", 0, false, false},
		{"错误状态", http.StatusBadRequest, "", "", 0, false, true},
		{"非法 Range", http.StatusNoContent, "x-y", "", 0, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: c.status, Header: http.Header{}}
			if c.rangeHdr != "" {
				resp.Header.Set("Range", c.rangeHdr)
			}
			if c.location != "" {
				resp.Header.Set("Location", c.location)
			}
			confirmed, amb, loc, err := ParseUploadStatus(resp)
			if (err != nil) != c.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, c.wantErr)
			}
			if err != nil {
				return
			}
			if confirmed != c.confirmed || amb != c.ambiguous || loc != c.location {
				t.Fatalf("got (%d,%v,%q) want (%d,%v,%q)", confirmed, amb, loc, c.confirmed, c.ambiguous, c.location)
			}
		})
	}
}

func TestFormatRange(t *testing.T) {
	if got := FormatRange(0, 100); got != "0-99" {
		t.Fatalf("got %q", got)
	}
	if got := FormatRange(1024, 1); got != "1024-1024" {
		t.Fatalf("got %q", got)
	}
	if got := FormatRange(0, 0); got != "" {
		t.Fatalf("got %q", got)
	}
	if got := FormatClientRange(0); got != "0-0" {
		t.Fatalf("got %q", got)
	}
	if got := FormatClientRange(100); got != "0-99" {
		t.Fatalf("got %q", got)
	}
}

func TestCheckChunkMin(t *testing.T) {
	if err := CheckChunkMin(0, 1024); err != nil {
		t.Fatal(err)
	}
	if err := CheckChunkMin(1024, 1024); err != nil {
		t.Fatal(err)
	}
	err := CheckChunkMin(2048, 1024)
	if err == nil || !strings.Contains(err.Error(), "安全上限") {
		t.Fatalf("应报告超限: %v", err)
	}
}

func TestBodyReader(t *testing.T) {
	data := strings.Repeat("x", 2500)
	br := NewBodyReader(strings.NewReader(data), 1000)
	buf := make([]byte, 1500)

	n, err := br.ReadChunk(buf)
	if n != 1000 || err != nil {
		t.Fatalf("首块 n=%d err=%v", n, err)
	}
	n, err = br.ReadChunk(buf)
	if n != 1000 || err != nil {
		t.Fatalf("次块 n=%d err=%v", n, err)
	}
	n, err = br.ReadChunk(buf)
	if n != 500 {
		t.Fatalf("尾块 n=%d", n)
	}
	if err == nil || !strings.Contains(err.Error(), "EOF") {
		t.Fatalf("尾块应以 EOF 结束: %v", err)
	}
	n, err = br.ReadChunk(buf)
	if n != 0 || err == nil {
		t.Fatalf("空读应返回 EOF: n=%d err=%v", n, err)
	}
}

// errReader 总是返回固定错误，用于模拟底层 body 截断或读失败。
type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

// TestBodyReaderDistinguishesTruncation（审查 5）：底层 body 截断（io.ErrUnexpectedEOF）
// 与真实读错误必须作为错误返回，不能归一化成正常 EOF；只有干净的 io.EOF 才是尾块。
func TestBodyReaderDistinguishesTruncation(t *testing.T) {
	dst := make([]byte, 8)

	// 正常尾块：底层以 io.EOF 干净结束。
	n, err := NewBodyReader(strings.NewReader("abc"), 0).ReadChunk(dst)
	if n != 3 || err != io.EOF {
		t.Fatalf("正常尾块应为 (3, io.EOF)，实际 (%d, %v)", n, err)
	}

	// 截断：客户端声明的长度没有传完（net/http 返回 io.ErrUnexpectedEOF）。
	truncated := io.MultiReader(strings.NewReader("abc"), errReader{io.ErrUnexpectedEOF})
	n, err = NewBodyReader(truncated, 0).ReadChunk(dst)
	if n != 3 || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("截断应为 (3, io.ErrUnexpectedEOF)，实际 (%d, %v)", n, err)
	}
	if err == io.EOF {
		t.Fatal("截断不得被归一化为 io.EOF")
	}

	// 截断发生在块的开头：同样必须是错误，而不是「空请求体」。
	n, err = NewBodyReader(errReader{io.ErrUnexpectedEOF}, 0).ReadChunk(dst)
	if n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("开头截断应为 (0, io.ErrUnexpectedEOF)，实际 (%d, %v)", n, err)
	}

	// 真实读错误原样返回。
	boom := errors.New("boom")
	n, err = NewBodyReader(io.MultiReader(strings.NewReader("ab"), errReader{boom}), 0).ReadChunk(dst)
	if n != 2 || !errors.Is(err, boom) {
		t.Fatalf("读错误应为 (2, boom)，实际 (%d, %v)", n, err)
	}

	// 读满一块不报错，之后才报告 EOF。
	br := NewBodyReader(strings.NewReader("abcdef"), 0)
	small := make([]byte, 3)
	for i := 0; i < 2; i++ {
		if n, err = br.ReadChunk(small); n != 3 || err != nil {
			t.Fatalf("第 %d 块应为 (3, nil)，实际 (%d, %v)", i+1, n, err)
		}
	}
	if n, err = br.ReadChunk(small); n != 0 || err != io.EOF {
		t.Fatalf("结束应为 (0, io.EOF)，实际 (%d, %v)", n, err)
	}

	// 持续返回 (0, nil) 的 reader 不得导致空转。
	stuck := NewBodyReader(errReader{nil}, 0)
	if _, err = stuck.ReadChunk(dst); err != io.ErrNoProgress {
		t.Fatalf("无进展读取应为 io.ErrNoProgress，实际 %v", err)
	}
}

func TestValidateRepo(t *testing.T) {
	valid := []string{"a", "backend", "a/b", "my-org/my_repo", "lib.deep/b-c_1"}
	for _, s := range valid {
		if err := ValidateRepo(s); err != nil {
			t.Fatalf("%q 应合法: %v", s, err)
		}
	}
	invalid := []string{"", "A", "../x", "a//b", "/a", "a/", "a b", strings.Repeat("a", 256)}
	for _, s := range invalid {
		if err := ValidateRepo(s); err == nil {
			t.Fatalf("%q 应非法", s)
		}
	}
}

func TestValidateUploadID(t *testing.T) {
	if err := ValidateUploadID("abc123"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"", "ABC", "../x", "a b", strings.Repeat("a", 129)} {
		if err := ValidateUploadID(s); err == nil {
			t.Fatalf("%q 应非法", s)
		}
	}
}

func TestSessionDigestVerification(t *testing.T) {
	s := NewSession("id1", "repo", "subj")
	data := []byte("hello world")
	s.HashBytes(0, data)
	s.MarkFullStream()
	if err := s.Confirm(int64(len(data))); err != nil {
		t.Fatal(err)
	}
	d, err := parseDigestForTest(HashOf(data))
	if err != nil {
		t.Fatal(err)
	}
	ok, verifiable := s.VerifyDigest(d)
	if !verifiable || !ok {
		t.Fatalf("应校验通过: ok=%v verifiable=%v", ok, verifiable)
	}

	// 错误 digest 必须校验失败。
	bad, _ := parseDigestForTest(HashOf([]byte("other")))
	ok, verifiable = s.VerifyDigest(bad)
	if !verifiable || ok {
		t.Fatalf("错误 digest 不应通过: ok=%v verifiable=%v", ok, verifiable)
	}
}

func TestSessionWithoutFullStreamNotVerifiable(t *testing.T) {
	// 会话式上传无法确认总长度，代理不得声称可校验。
	s := NewSession("id3", "repo", "subj")
	data := []byte("abcdef")
	s.HashBytes(0, data)
	_ = s.Confirm(6)
	d, _ := parseDigestForTest(HashOf(data))
	_, verifiable := s.VerifyDigest(d)
	if verifiable {
		t.Fatal("未声明完整流时不应校验")
	}
}

func TestSessionHashGapAbandonsVerification(t *testing.T) {
	s := NewSession("id2", "repo", "subj")
	data := []byte("abcdef")
	// 跳过第一个字节：offset 1 与 hashed 0 不一致，应永久放弃校验。
	s.HashBytes(1, data[1:])
	_ = s.Confirm(6)
	s.MarkFullStream()
	d, _ := parseDigestForTest(HashOf(data))
	_, verifiable := s.VerifyDigest(d)
	if verifiable {
		t.Fatal("存在未知字节时不应声称可校验")
	}
}

func TestManagerLimitsAndTTL(t *testing.T) {
	m := NewManager(2, 50*time.Millisecond)
	defer m.Close()
	for i := 0; i < 2; i++ {
		s := NewSession(string(rune('a'+i)), "repo", "subj")
		if err := m.Create(s); err != nil {
			t.Fatal(err)
		}
	}
	// 第三个应挤出最久未用的一个。
	if err := m.Create(NewSession("c", "repo", "subj")); err != nil {
		t.Fatalf("应能挤出旧会话: %v", err)
	}
	if m.Len() != 2 {
		t.Fatalf("会话数应为 2，实际 %d", m.Len())
	}
}

// TestEvictionSkipsBusySessions（审查 7）：容量满时只能淘汰空闲会话，
// 正在处理请求的会话不得被淘汰，否则该请求后续的 PUT 会得到 404。
func TestEvictionSkipsBusySessions(t *testing.T) {
	m := NewManager(2, time.Hour)
	defer m.Close()
	for _, id := range []string{"a", "b"} {
		if err := m.Create(NewSession(id, "repo", "subj")); err != nil {
			t.Fatal(err)
		}
	}
	busy, err := m.Acquire("a")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond) // 让 a 成为「最久未用」的会话

	if err := m.Create(NewSession("c", "repo", "subj")); err != nil {
		t.Fatalf("应能淘汰空闲会话: %v", err)
	}
	if _, ok := m.Lookup("a"); !ok {
		t.Fatal("正在处理请求的会话被淘汰")
	}
	if _, ok := m.Lookup("b"); ok {
		t.Fatal("应淘汰空闲会话 b")
	}
	if m.Len() != 2 {
		t.Fatalf("会话数应为 2，实际 %d", m.Len())
	}
	m.Release(busy, false)
	if _, ok := m.Lookup("a"); !ok {
		t.Fatal("被占用的会话在请求结束后应仍然可用")
	}
}

// TestCreateRejectedWhenAllSessionsBusy（审查 7）：容量已满且全部被占用时拒绝新建，
// 而不是淘汰任何一个正在处理请求的会话。
func TestCreateRejectedWhenAllSessionsBusy(t *testing.T) {
	m := NewManager(1, time.Hour)
	defer m.Close()
	if err := m.Create(NewSession("a", "repo", "subj")); err != nil {
		t.Fatal(err)
	}
	busy, err := m.Acquire("a")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Create(NewSession("b", "repo", "subj")); err == nil {
		t.Fatal("容量满且全部被占用时应拒绝新建")
	}
	if m.Len() != 1 {
		t.Fatalf("会话数应为 1，实际 %d", m.Len())
	}
	m.Release(busy, false)
	if _, ok := m.Lookup("a"); !ok {
		t.Fatal("被拒绝的 Create 不得影响现有会话")
	}
	// 空出后可以新建，并淘汰空闲的 a。
	if err := m.Create(NewSession("b", "repo", "subj")); err != nil {
		t.Fatalf("空闲后应能新建: %v", err)
	}
}

// TestExpireIdleSkipsBusySessions（审查 7）：TTL 回收不得移除正在处理请求的会话，
// 即使它最近一次活动已经超过空闲阈值（例如单个分片在慢速重试中）。
func TestExpireIdleSkipsBusySessions(t *testing.T) {
	base := time.Now()
	m := NewManager(4, time.Minute)
	defer m.Close()
	m.now = func() time.Time { return base }
	for _, id := range []string{"a", "b"} {
		if err := m.Create(NewSession(id, "repo", "subj")); err != nil {
			t.Fatal(err)
		}
	}
	busy, err := m.Acquire("a")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Release(busy, false)

	later := base.Add(2 * time.Minute)
	m.now = func() time.Time { return later }
	m.expireIdle()

	if _, ok := m.Lookup("a"); !ok {
		t.Fatal("正在处理请求的会话被 TTL 回收")
	}
	if _, ok := m.Lookup("b"); ok {
		t.Fatal("空闲会话 b 应被 TTL 回收")
	}
}

func FuzzValidateRepo(f *testing.F) {
	f.Add("backend")
	f.Add("a/b/c")
	f.Add("../x")
	f.Fuzz(func(t *testing.T, s string) {
		if err := ValidateRepo(s); err != nil {
			return
		}
		if strings.Contains(s, "..") || strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") {
			t.Fatalf("接受了危险仓库名 %q", s)
		}
	})
}
