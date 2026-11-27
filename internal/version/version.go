// Package version 提供版本信息，可在构建时通过 -ldflags 覆盖。
package version

// Version 是语义化版本号。发布构建通过
// -X github.com/liushidai/ocichunk/internal/version.Version=1.0.0 覆盖。
var Version = "1.0.0-dev"

// Commit 是构建时的提交标识，可选。
var Commit = "unknown"

// String 返回完整版本串。
func String() string {
	return "ocichunk " + Version + " (commit " + Commit + ")"
}
