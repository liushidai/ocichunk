// Package digest 提供 OCI digest 与 Content-Range/Range 头的严格解析。
package digest

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// 支持的摘要算法。1.0 只需处理主流算法，未知算法明确失败。
var supportedAlgorithms = map[string]int{
	"sha256": 64,
	"sha512": 128,
}

var digestPattern = regexp.MustCompile(`^([a-z0-9]+(?:[.+_-][a-z0-9]+)*):([a-zA-Z0-9=_-]+)$`)

// ErrInvalid 表示 digest 语法或算法不被接受。
var ErrInvalid = errors.New("非法 digest")

// Digest 是已解析并校验的 OCI digest。
type Digest struct {
	Algorithm string
	Hex       string
}

// Parse 校验 `<algorithm>:<hex>` 形式的 digest。
func Parse(s string) (Digest, error) {
	m := digestPattern.FindStringSubmatch(s)
	if m == nil {
		return Digest{}, fmt.Errorf("%w: %q", ErrInvalid, s)
	}
	alg, hex := m[1], m[2]
	expectLen, ok := supportedAlgorithms[alg]
	if !ok {
		return Digest{}, fmt.Errorf("%w: 不支持的算法 %q（仅支持 sha256/sha512）", ErrInvalid, alg)
	}
	if len(hex) != expectLen {
		return Digest{}, fmt.Errorf("%w: %s 长度应为 %d 个十六进制字符，实际 %d", ErrInvalid, alg, expectLen, len(hex))
	}
	for i := 0; i < len(hex); i++ {
		c := hex[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return Digest{}, fmt.Errorf("%w: 含非小写十六进制字符 %q", ErrInvalid, string(c))
		}
	}
	return Digest{Algorithm: alg, Hex: hex}, nil
}

// String 返回规范形式。
func (d Digest) String() string {
	return d.Algorithm + ":" + d.Hex
}

// ByteRange 表示闭区间的字节范围 [Start, End]。
type ByteRange struct {
	Start int64
	End   int64
}

// Len 返回闭区间长度。
func (r ByteRange) Len() int64 {
	if r.End < r.Start {
		return 0
	}
	return r.End - r.Start + 1
}

var rangePattern = regexp.MustCompile(`^([0-9]+)-([0-9]+)$`)

// ParseContentRange 解析 OCI 上传使用的 `start-end` 形式（闭区间，无 bytes= 前缀）。
// 同时容忍 Docker 风格 `bytes start-end/total` 与 `bytes start-end`，便于对接真实上游。
func ParseContentRange(s string) (ByteRange, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return ByteRange{}, errors.New("Content-Range 为空")
	}
	s = strings.TrimPrefix(s, "bytes ")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	m := rangePattern.FindStringSubmatch(s)
	if m == nil {
		return ByteRange{}, fmt.Errorf("非法 Content-Range %q", s)
	}
	start, err := parseNonNegativeInt(m[1])
	if err != nil {
		return ByteRange{}, fmt.Errorf("非法 Content-Range %q: %w", s, err)
	}
	end, err := parseNonNegativeInt(m[2])
	if err != nil {
		return ByteRange{}, fmt.Errorf("非法 Content-Range %q: %w", s, err)
	}
	if end < start {
		return ByteRange{}, fmt.Errorf("非法 Content-Range %q: end 小于 start", s)
	}
	return ByteRange{Start: start, End: end}, nil
}

// ParseRangeHeader 解析上游上传状态响应里的 Range 头。返回 end 值。
// 注意 `0-0` 在空会话中是有歧义的（见规格 8 节），本函数只做解析，不判定语义。
func ParseRangeHeader(s string) (ByteRange, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return ByteRange{}, errors.New("Range 为空")
	}
	s = strings.TrimPrefix(s, "bytes ")
	m := rangePattern.FindStringSubmatch(s)
	if m == nil {
		return ByteRange{}, fmt.Errorf("非法 Range %q", s)
	}
	start, err := parseNonNegativeInt(m[1])
	if err != nil {
		return ByteRange{}, err
	}
	end, err := parseNonNegativeInt(m[2])
	if err != nil {
		return ByteRange{}, err
	}
	if start != 0 {
		return ByteRange{}, fmt.Errorf("上传进度 Range 必须从 0 开始，实际 %q", s)
	}
	if end < start {
		return ByteRange{}, fmt.Errorf("非法 Range %q: end 小于 start", s)
	}
	return ByteRange{Start: start, End: end}, nil
}

func parseNonNegativeInt(s string) (int64, error) {
	var n int64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("含非数字字符 %q", string(c))
		}
		if n > (1<<62)/10 {
			return 0, errors.New("数值溢出")
		}
		n = n*10 + int64(c-'0')
	}
	return n, nil
}
