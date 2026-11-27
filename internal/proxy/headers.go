package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/liushidai/ocichunk/internal/registry"
)

// relayUpstreamError 把上游错误响应脱敏后转发给客户端。
func (s *Server) relayUpstreamError(w http.ResponseWriter, resp *http.Response) {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamErrorBody))
	status := resp.StatusCode
	switch status {
	case http.StatusUnauthorized:
		s.basicChallengeIfAny(w, resp)
	case http.StatusForbidden, http.StatusNotFound, http.StatusBadRequest,
		http.StatusRequestEntityTooLarge, http.StatusRequestedRangeNotSatisfiable,
		http.StatusTooManyRequests, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
	default:
		status = http.StatusBadGateway
	}
	// 只复制安全的白名单头，绝不回显上游 Location 与 Link（二者都可能含上游绝对地址）。
	copyHeaders(w.Header(), resp.Header, map[string]bool{"Location": true, "Link": true})
	// 正文可能已被 LimitReader 截短，必须用实际写出的字节数覆盖上游的长度声明，
	// 否则客户端会因 Content-Length 与实际不符报 unexpected EOF。
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// maxUpstreamErrorBody 是转发上游错误体时保留的最大字节数。
const maxUpstreamErrorBody = 32 << 10

func (s *Server) basicChallengeIfAny(w http.ResponseWriter, resp *http.Response) {
	if v := resp.Header.Get("WWW-Authenticate"); v != "" && !strings.Contains(strings.ToLower(v), "bearer") {
		w.Header().Set("WWW-Authenticate", v)
	} else if s.basic != nil {
		s.basic.Challenge(w)
	}
}

// rewriteLocationHeader 把上游 Location 改写为客户端可访问的本地地址。
// 对未知的上传 Location（如 blob 最终位置）指向本地代理的等价路径。
func (s *Server) rewriteLocationHeader(base *url.URL, h http.Header) error {
	loc := h.Get("Location")
	if loc == "" {
		return nil
	}
	out, err := s.localizeURL(base, loc)
	if err != nil {
		return err
	}
	h.Set("Location", out)
	return nil
}

// localizeURL 把上游返回的绝对或相对 URL 解析、校验同源后改写为代理本地地址：
// 输出 `<EscapedPath>?<RawQuery>`，丢弃 scheme 与 host。路径必须位于 /v2/ 之下，
// 否则视为不受信地址（ErrForeignLocation）。
func (s *Server) localizeURL(base *url.URL, rawURL string) (string, error) {
	resolved, err := s.client.Checker().Resolve(base, strings.TrimSpace(rawURL))
	if err != nil {
		return "", err
	}
	// 保持 path 与 query 原样：上游路径可直接映射，客户端仍只能访问代理。
	p := resolved.EscapedPath()
	if !strings.HasPrefix(p, "/v2/") {
		return "", fmt.Errorf("%w: 路径不在 /v2/ 下", registry.ErrForeignLocation)
	}
	out := "/" + strings.TrimPrefix(p, "/")
	if resolved.RawQuery != "" {
		out += "?" + resolved.RawQuery
	}
	return out, nil
}

// rewriteLinkHeader 把 RFC 8288 Link 头中的上游 URL 改写为代理本地地址。
//
// Link 是逗号分隔的列表，每项形如 `<uri>; rel="next"; type="x"`。URI 位于 `<...>` 内
// （可以含逗号），参数原样保留。任一项 URI 指向外域或不在 /v2/ 下时整份响应拒绝：
// 既不能把上游地址泄漏给客户端，也不能静默丢弃导致分页被悄悄截断。
// 不含 `<...>` 的畸形项无法解析，原样保留。
func (s *Server) rewriteLinkHeader(base *url.URL, h http.Header) error {
	values := h.Values("Link")
	if len(values) == 0 {
		return nil
	}
	rewritten := make([]string, 0, len(values))
	for _, v := range values {
		var sb strings.Builder
		for _, item := range splitLinkItems(v) {
			prefix, uri, params, found := parseLinkItem(item.text)
			if !found {
				// 畸形项：原样保留，不改写。
				sb.WriteString(item.text)
				sb.WriteString(item.sep)
				continue
			}
			localized, err := s.localizeURL(base, uri)
			if err != nil {
				return err
			}
			sb.WriteString(prefix)
			sb.WriteString("<")
			sb.WriteString(localized)
			sb.WriteString(">")
			sb.WriteString(params)
			sb.WriteString(item.sep)
		}
		rewritten = append(rewritten, sb.String())
	}
	// 覆盖所有大小写变体，避免残留未改写的上游地址。
	for k := range h {
		if strings.EqualFold(k, "Link") {
			delete(h, k)
		}
	}
	h["Link"] = rewritten
	return nil
}

// linkItem 是 Link 头拆分后的单项：text 是去掉分隔符的原始文本，sep 是该项之后的分隔
// 符（含逗号与随后的空白，最后一项为空）。
type linkItem struct {
	text string
	sep  string
}

// splitLinkItems 按 RFC 8288 拆分单个 Link 头值：逗号若出现在 `<...>` 或引号内则不作为
// 分隔符。分隔符（逗号及其后的空白）附加到前一项，保证重新拼接后格式不变。
func splitLinkItems(v string) []linkItem {
	var items []linkItem
	depth := 0
	inQuote := false
	start := 0
	for i := 0; i < len(v); i++ {
		switch c := v[i]; c {
		case '"':
			if depth == 0 && !isEscaped(v, i) {
				inQuote = !inQuote
			}
		case '<':
			if !inQuote {
				depth++
			}
		case '>':
			if !inQuote && depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 && !inQuote {
				// 把逗号后的空白一起并入分隔符。
				j := i + 1
				for j < len(v) && (v[j] == ' ' || v[j] == '\t') {
					j++
				}
				items = append(items, linkItem{text: v[start:i], sep: v[i:j]})
				start = j
				// 回到 j-1，让下一轮循环从新项的起始字符重新判定括号/引号。
				i = j - 1
			}
		}
	}
	items = append(items, linkItem{text: v[start:]})
	return items
}

// isEscaped 判断位置 i 的字符是否被反斜杠转义（引号内的 `\"` 不结束引号）。
func isEscaped(s string, i int) bool {
	n := 0
	for j := i - 1; j >= 0 && s[j] == '\\'; j-- {
		n++
	}
	return n%2 == 1
}

// parseLinkItem 从单个 Link 项中抽出 `<...>` 内的 URI 与其后的参数串（含 `; ` 前缀，
// 保持逐字原样）。没有 `<...>` 时返回 found=false。
// prefix 是 `<` 之前的文本（正常为空；按「除 URI 外逐字保留」的原则原样带回）。
func parseLinkItem(item string) (prefix, uri, params string, found bool) {
	open := strings.IndexByte(item, '<')
	if open < 0 {
		return "", "", "", false
	}
	closeIdx := strings.IndexByte(item[open+1:], '>')
	if closeIdx < 0 {
		return "", "", "", false
	}
	return item[:open], item[open+1 : open+1+closeIdx], item[open+1+closeIdx+1:], true
}

// hop-by-hop 头，禁止转发。
var hopHeaders = map[string]bool{
	"Connection":          true,
	"Proxy-Connection":    true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

// forwardedHeaders 过滤 hop-by-hop 与认证相关头。
func forwardedHeaders(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vs := range h {
		ck := http.CanonicalHeaderKey(k)
		if hopHeaders[ck] {
			continue
		}
		switch ck {
		case "Authorization", "Host", "Content-Length", "Accept-Encoding", "X-Request-Id":
			continue
		}
		out[ck] = append([]string(nil), vs...)
	}
	return out
}

// copyHeaders 复制响应头，忽略 hop-by-hop 与指定头。
func copyHeaders(dst, src http.Header, skip map[string]bool) {
	for k, vs := range src {
		ck := http.CanonicalHeaderKey(k)
		if hopHeaders[ck] || skip[ck] {
			continue
		}
		for _, v := range vs {
			dst.Add(ck, v)
		}
	}
}

// writeOCIError 输出符合 OCI 错误格式的 JSON。
func writeOCIError(w http.ResponseWriter, status int, code, message string) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Docker-Distribution-API-Version", "registry/2.0")
	h.Set("Content-Length", strconv.Itoa(len(ociErrorBody(code, message))))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, ociErrorBody(code, message))
}

func ociErrorBody(code, message string) string {
	msg := strings.ReplaceAll(message, `"`, `\"`)
	return `{"errors":[{"code":"` + code + `","message":"` + msg + `"}]}`
}
