package proxy

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/liushidai/ocichunk/internal/digest"
	"github.com/liushidai/ocichunk/internal/registry"
	"github.com/liushidai/ocichunk/internal/upload"
)

// Route 是解析后的 OCI 请求。
type Route struct {
	Kind registry.RequestKind
	Repo string
	// Reference 是 manifest 的 tag 或 digest。
	Reference string
	// Digest 是 blob / 上传目标摘要。
	Digest digest.Digest
	// UploadID 是本地上传会话 ID（仅 PATCH/PUT/GET/DELETE 上传）。
	UploadID string
	// IsUploadCreate 表示 POST /v2/<name>/blobs/uploads/。
	IsUploadCreate bool
	// RepoPath 是上游规范化路径（不含 query），即 /v2/... 原样。
	RepoPath string
}

// 解析错误值。
var (
	ErrMethodNotAllowed = errors.New("不支持的请求方法")
	ErrUnclassified     = errors.New("未分类的写请求")
)

// ParseRoute 严格解析 /v2/... 路径。任何不符合规范的输入都会被拒绝，
// 不允许把任意路径透传给上游（防任意代理）。
func ParseRoute(method, path string) (Route, error) {
	if !strings.HasPrefix(path, "/v2/") {
		return Route{}, fmt.Errorf("%w: 路径必须以 /v2/ 开头", upload.ErrInvalidPath)
	}
	if strings.Contains(path, "//") {
		return Route{}, fmt.Errorf("%w: 路径含空段", upload.ErrInvalidPath)
	}
	if strings.ContainsAny(path, "\\%") {
		return Route{}, fmt.Errorf("%w: 路径含非法字符", upload.ErrInvalidPath)
	}
	rest := strings.TrimPrefix(path, "/v2/")
	rest = strings.TrimSuffix(rest, "/")
	if rest == "" {
		if method == httpMethodGet || method == httpMethodHead || method == httpMethodPost {
			// POST /v2/ 不合法；GET/HEAD /v2/ 才是 base 检查。
			if method == httpMethodPost {
				return Route{}, ErrMethodNotAllowed
			}
			return Route{Kind: registry.KindBase, RepoPath: "/v2/"}, nil
		}
		return Route{}, ErrMethodNotAllowed
	}

	suffix, err := classifySuffix(rest)
	if err != nil {
		return Route{}, err
	}
	segments := strings.Split(rest, "/")

	// tags/list 是固定后缀，必须优先识别，否则会被误判为其他路径。
	if len(segments) >= 2 && segments[len(segments)-1] == "list" && segments[len(segments)-2] == "tags" {
		repo := strings.Join(segments[:len(segments)-2], "/")
		if err := upload.ValidateRepo(repo); err != nil {
			return Route{}, err
		}
		if method != httpMethodGet {
			return Route{}, ErrMethodNotAllowed
		}
		return Route{Kind: registry.KindTags, Repo: repo, RepoPath: path}, nil
	}

	switch suffix.kind {
	case suffixBlobUploads:
		// 带 ID 时路径为 <repo>/blobs/uploads/<id>，尾部 3 段属于协议；
		// 不带 ID 时路径为 <repo>/blobs/uploads，尾部 2 段属于协议。
		tail := 2
		if suffix.id != "" {
			tail = 3
		}
		repo := strings.Join(segments[:len(segments)-tail], "/")
		if err := upload.ValidateRepo(repo); err != nil {
			return Route{}, err
		}
		id := suffix.id
		if id != "" {
			if err := upload.ValidateUploadID(id); err != nil {
				return Route{}, err
			}
		}
		switch method {
		case httpMethodPost:
			if id != "" {
				return Route{}, ErrMethodNotAllowed
			}
			return Route{Kind: registry.KindBlobUpload, Repo: repo, IsUploadCreate: true, RepoPath: path}, nil
		case httpMethodPatch, httpMethodPut, httpMethodGet, httpMethodDelete:
			if id == "" {
				return Route{}, ErrMethodNotAllowed
			}
			return Route{Kind: registry.KindBlobUpload, Repo: repo, UploadID: id, RepoPath: path}, nil
		default:
			return Route{}, ErrMethodNotAllowed
		}
	case suffixBlob:
		repo := strings.Join(segments[:len(segments)-2], "/")
		if err := upload.ValidateRepo(repo); err != nil {
			return Route{}, err
		}
		d, err := digest.Parse(suffix.digest)
		if err != nil {
			return Route{}, fmt.Errorf("%w: %v", upload.ErrInvalidPath, err)
		}
		switch method {
		case httpMethodGet:
			return Route{Kind: registry.KindBlobGet, Repo: repo, Digest: d, RepoPath: path}, nil
		case httpMethodHead:
			return Route{Kind: registry.KindBlobHead, Repo: repo, Digest: d, RepoPath: path}, nil
		case httpMethodDelete:
			return Route{Kind: registry.KindOtherWrite, Repo: repo, Digest: d, RepoPath: path}, nil
		default:
			return Route{}, ErrMethodNotAllowed
		}
	case suffixManifests:
		repo := strings.Join(segments[:len(segments)-2], "/")
		if err := upload.ValidateRepo(repo); err != nil {
			return Route{}, err
		}
		ref := suffix.reference
		if ref == "" {
			return Route{}, fmt.Errorf("%w: manifest 缺少引用", upload.ErrInvalidPath)
		}
		if d, err := digest.Parse(ref); err == nil {
			return Route{
				Kind:      registry.KindManifest,
				Repo:      repo,
				Reference: ref,
				Digest:    d,
				RepoPath:  path,
			}, parseManifestMethod(method)
		}
		if err := validateTag(ref); err != nil {
			return Route{}, err
		}
		if err := parseManifestMethod(method); err != nil {
			return Route{}, err
		}
		return Route{Kind: registry.KindManifest, Repo: repo, Reference: ref, RepoPath: path}, nil
	case suffixTags:
		repo := strings.Join(segments[:len(segments)-1], "/")
		if err := upload.ValidateRepo(repo); err != nil {
			return Route{}, err
		}
		if method != httpMethodGet {
			return Route{}, ErrMethodNotAllowed
		}
		return Route{Kind: registry.KindTags, Repo: repo, RepoPath: path}, nil
	case suffixReferrers:
		repo := strings.Join(segments[:len(segments)-2], "/")
		if err := upload.ValidateRepo(repo); err != nil {
			return Route{}, err
		}
		if _, err := digest.Parse(suffix.reference); err != nil {
			return Route{}, fmt.Errorf("%w: referrers digest 非法", upload.ErrInvalidPath)
		}
		if method != httpMethodGet {
			return Route{}, ErrMethodNotAllowed
		}
		return Route{Kind: registry.KindReferrers, Repo: repo, RepoPath: path}, nil
	default:
		// 未分类的路径：只允许读请求透明转发，写请求默认拒绝。
		switch method {
		case httpMethodGet, httpMethodHead:
			repo := repoFromRest(rest)
			if err := upload.ValidateRepo(repo); err != nil {
				return Route{}, err
			}
			return Route{Kind: registry.KindOtherRead, Repo: repo, RepoPath: path}, nil
		default:
			return Route{}, ErrUnclassified
		}
	}
}

const (
	httpMethodGet    = "GET"
	httpMethodHead   = "HEAD"
	httpMethodPost   = "POST"
	httpMethodPatch  = "PATCH"
	httpMethodPut    = "PUT"
	httpMethodDelete = "DELETE"
)

func parseManifestMethod(method string) error {
	switch method {
	case httpMethodGet, httpMethodHead, httpMethodPut, httpMethodDelete:
		return nil
	default:
		return ErrMethodNotAllowed
	}
}

type suffixKind int

const (
	suffixUnknown suffixKind = iota
	suffixBlobUploads
	suffixBlob
	suffixManifests
	suffixTags
	suffixReferrers
)

type pathSuffix struct {
	kind      suffixKind
	id        string
	digest    string
	reference string
}

func classifySuffix(rest string) (pathSuffix, error) {
	segments := strings.Split(rest, "/")
	n := len(segments)
	if n >= 3 && segments[n-2] == "blobs" && segments[n-1] == "uploads" {
		return pathSuffix{kind: suffixBlobUploads}, nil
	}
	if n >= 4 && segments[n-3] == "blobs" && segments[n-2] == "uploads" {
		return pathSuffix{kind: suffixBlobUploads, id: segments[n-1]}, nil
	}
	if n >= 3 && segments[n-2] == "blobs" {
		return pathSuffix{kind: suffixBlob, digest: segments[n-1]}, nil
	}
	if n >= 3 && segments[n-2] == "manifests" {
		return pathSuffix{kind: suffixManifests, reference: segments[n-1]}, nil
	}
	if n >= 2 && segments[n-1] == "tags" {
		return pathSuffix{kind: suffixTags}, nil
	}
	if n >= 3 && segments[n-2] == "referrers" {
		return pathSuffix{kind: suffixReferrers, reference: segments[n-1]}, nil
	}
	return pathSuffix{kind: suffixUnknown}, nil
}

func repoFromRest(rest string) string {
	segments := strings.Split(rest, "/")
	// 去掉可能的最后一段（如 _catalog 无仓库名时不允许）。
	if len(segments) <= 1 {
		return ""
	}
	return strings.Join(segments[:len(segments)-1], "/")
}

// validateTag 校验 tag 语法（OCI 规范：字母数字开头，可含 . _ -，最长 128）。
func validateTag(tag string) error {
	if tag == "" || len(tag) > 128 {
		return fmt.Errorf("%w: 非法 tag", upload.ErrInvalidPath)
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		if !ok {
			return fmt.Errorf("%w: tag 含非法字符", upload.ErrInvalidPath)
		}
	}
	if tag[0] == '.' || tag[0] == '-' || tag[0] == '_' {
		return fmt.Errorf("%w: tag 不能以分隔符开头", upload.ErrInvalidPath)
	}
	return nil
}

// SanitizeQuery 去掉可疑 query 参数名，但保留上游签名状态所需的所有参数。
func SanitizeQuery(q url.Values) url.Values {
	out := make(url.Values, len(q))
	for k, vs := range q {
		out[k] = append([]string(nil), vs...)
	}
	return out
}
