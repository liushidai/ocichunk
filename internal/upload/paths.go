package upload

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/liushidai/ocichunk/internal/digest"
)

// ErrInvalidPath 表示请求路径不符合 OCI 分布规范。
var ErrInvalidPath = errors.New("非法 OCI 路径")

// repositoryPattern 是 OCI 分布规范对仓库名的约束（小写、以分隔符分段）。
var repositoryPattern = regexp.MustCompile(`^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*$`)

// MaxRepositoryLen 是仓库名最大长度。
const MaxRepositoryLen = 255

// ValidateRepo 严格校验仓库名，拒绝大写、空段、点段与超长名称。
func ValidateRepo(name string) error {
	if name == "" {
		return fmt.Errorf("%w: 仓库名为空", ErrInvalidPath)
	}
	if len(name) > MaxRepositoryLen {
		return fmt.Errorf("%w: 仓库名超过 %d 字节", ErrInvalidPath, MaxRepositoryLen)
	}
	if !repositoryPattern.MatchString(name) {
		return fmt.Errorf("%w: 仓库名 %q 不符合 OCI 规范", ErrInvalidPath, name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("%w: 仓库名包含非法段 %q", ErrInvalidPath, seg)
		}
	}
	return nil
}

// ValidateUploadID 校验客户端提交的本地会话 ID。
func ValidateUploadID(id string) error {
	if id == "" || len(id) > 128 {
		return fmt.Errorf("%w: 非法上传会话 ID", ErrInvalidPath)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return fmt.Errorf("%w: 非法上传会话 ID", ErrInvalidPath)
		}
	}
	return nil
}

// BlobsUploadsPath 返回创建上传会话的上游路径。
func BlobsUploadsPath(repo string) string {
	return "/v2/" + repo + "/blobs/uploads/"
}

// BlobPath 返回 blob 的上游路径。
func BlobPath(repo string, d digest.Digest) string {
	return "/v2/" + repo + "/blobs/" + d.String()
}

// ManifestPath 返回 manifest 的上游路径。tag 或 digest 均已由调用方校验。
func ManifestPath(repo, reference string) string {
	return "/v2/" + repo + "/manifests/" + reference
}

// JoinUploadPath 在规范化仓库名下构造本地会话路径。
func JoinUploadPath(repo, id string) string {
	return "/v2/" + repo + "/blobs/uploads/" + id
}
