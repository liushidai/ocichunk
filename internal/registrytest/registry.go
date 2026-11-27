// Package registrytest 提供可注入故障的 mock OCI Registry，用于代理测试。
package registrytest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Upload 是 mock 上游的上传会话。
type Upload struct {
	ID       string
	Repo     string
	data     []byte
	Location string
	// lastPatchLen 是最近一次「完整接收」的 PATCH 请求体长度，用于严格校验最小分片。
	// 被中断（只接受前缀）的分片不计入，记为 0。
	lastPatchLen int64
	// minKnown 表示上游已向客户端公布过 OCI-Chunk-Min-Length。
	minKnown bool
}

// Fault 描述一次可注入的故障。
type Fault struct {
	// Status 非 0 时以该状态码直接响应。
	Status int
	// Delay 在响应前等待。
	Delay time.Duration
	// DropResponse 写入部分响应后关闭连接（模拟响应丢失）。
	DropResponse bool
	// CommitBeforeDrop 仅用于 PUT 故障：先按成功路径提交 blob 并关闭会话，再断开连接，
	// 模拟「最终 PUT 已提交但响应丢失」。
	CommitBeforeDrop bool
	// MessyRange 让 PATCH 返回错误 Range。
	MessyRange string
	// AcceptPrefix 大于 0 时只接受该长度的前缀并返回对应的短 Range，
	// 模拟上游部分写入后以 202 确认。
	AcceptPrefix int64
	// ConsumeBody 为 true 时先完整读取 body 再注入故障，模拟“已写入但响应丢失”。
	ConsumeBody bool
	// ChunkMin 在 POST 响应中返回 OCI-Chunk-Min-Length。
	ChunkMin int64
	// ForeignLocation 让 POST 返回外域 Location。
	ForeignLocation bool
	// Redirect 让响应 307 到外域。
	Redirect string
}

// Registry 是 mock 上游。
type Registry struct {
	Server *httptest.Server

	mu        sync.Mutex
	blobs     map[string][]byte // key: repo + "@" + digest
	manifests map[string]manifestEntry
	uploads   map[string]*Upload
	nextID    int

	// 统计
	Requests      []RequestRecord
	PatchBodies   []int64
	MaxBodySeen   int64
	Patches       int
	FinalPuts     int
	StatusQueries int

	// 认证
	RequireAuth bool
	Username    string
	Password    string
	// Challenges 记录返回过的 WWW-Authenticate。
	BearerMode bool

	// faults 按 (method, pathSuffix) 排队注入。
	faults map[string][]Fault
	// FailNextPatch 是剩余需要注入故障的 PATCH 次数。
	patchFaults  []Fault
	postFaults   []Fault
	putFaults    []Fault
	statusFaults []Fault

	// LocationMode 控制 Location 风格："path" 返回相对路径，"absolute" 返回绝对 URL，
	// "withquery" 在 Location 上附加签名 query，"rotating" 让每次响应都返回带新版本号的
	// Location，写请求必须携带最新版本（模拟会轮换上传地址的上游）。
	LocationMode string
	// ChunkMin 在每次 POST 响应中返回。
	ChunkMin int64
	// StatusRange0OnEmpty 让空会话查询返回 0-0（Zot 行为）。
	StatusRange0OnEmpty bool
	// EnforceChunkMin 严格校验 OCI-Chunk-Min-Length：小于最小值的完整 PATCH
	// 只允许作为 PUT 之前的最后一块，否则下一个 PATCH 返回 416。
	EnforceChunkMin bool
	// AnnounceChunkMinOnPatchOnly 让 OCI-Chunk-Min-Length 只在 PATCH 的 202 响应中公布，
	// 建会话的 POST 响应不返回（模拟较晚才告知约束的上游）。
	AnnounceChunkMinOnPatchOnly bool

	// Hook 是通用请求钩子：非 nil 时在每个请求（通过认证检查之后）最先调用。
	// 返回 true 表示请求已由钩子完整处理，mock 不再继续。
	// 用于 mock 没有内置故障开关的场景（如下载延迟、连接中途断开、自定义响应头）。
	Hook func(w http.ResponseWriter, req *http.Request) bool

	// stateSeq 是 rotating 模式下的 Location 版本号。
	stateSeq int
}

type manifestEntry struct {
	body        []byte
	contentType string
	digest      string
}

// RequestRecord 记录一次上游收到的请求。
type RequestRecord struct {
	Method  string
	Path    string
	Query   string
	Length  int64
	RangeHd string
	Status  int
	// ContentLength 是上游收到的请求体声明长度；-1 表示未知长度（chunked）。
	ContentLength int64
}

// New 创建并启动 mock registry。
func New() *Registry {
	r := &Registry{
		blobs:        make(map[string][]byte),
		manifests:    make(map[string]manifestEntry),
		uploads:      make(map[string]*Upload),
		faults:       make(map[string][]Fault),
		LocationMode: "path",
	}
	r.Server = httptest.NewTLSServer(http.HandlerFunc(r.handle))
	return r
}

// TLSClient 返回信任本 mock 证书的客户端，仅测试使用。
func (r *Registry) TLSClient() *http.Client {
	return r.Server.Client()
}

// Close 关闭服务。
func (r *Registry) Close() { r.Server.Close() }

// URL 返回 base URL。
func (r *Registry) URL() string { return r.Server.URL }

// AddBlob 预置一个 blob。
func (r *Registry) AddBlob(repo string, data []byte) string {
	sum := sha256.Sum256(data)
	dgst := "sha256:" + hex.EncodeToString(sum[:])
	r.mu.Lock()
	r.blobs[repo+"@"+dgst] = append([]byte(nil), data...)
	r.mu.Unlock()
	return dgst
}

// Blob 读取 blob。
func (r *Registry) Blob(repo, dgst string) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.blobs[repo+"@"+dgst]
	return b, ok
}

// AddManifest 预置 manifest。
func (r *Registry) AddManifest(repo, ref string, body []byte, contentType string) string {
	sum := sha256.Sum256(body)
	dgst := "sha256:" + hex.EncodeToString(sum[:])
	r.mu.Lock()
	r.manifests[repo+"@"+ref] = manifestEntry{body: body, contentType: contentType, digest: dgst}
	r.mu.Unlock()
	return dgst
}

// Manifest 读取 manifest。
func (r *Registry) Manifest(repo, ref string) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m, ok := r.manifests[repo+"@"+ref]
	return m.body, ok
}

// InjectPatchFault 注入一次 PATCH 故障。
func (r *Registry) InjectPatchFault(f Fault) {
	r.mu.Lock()
	r.patchFaults = append(r.patchFaults, f)
	r.mu.Unlock()
}

// InjectPostFault 注入一次 POST 故障。
func (r *Registry) InjectPostFault(f Fault) {
	r.mu.Lock()
	r.postFaults = append(r.postFaults, f)
	r.mu.Unlock()
}

// InjectPutFault 注入一次 PUT 故障。
func (r *Registry) InjectPutFault(f Fault) {
	r.mu.Lock()
	r.putFaults = append(r.putFaults, f)
	r.mu.Unlock()
}

// InjectStatusFault 注入一次上传状态查询（GET <upload-location>）故障。
func (r *Registry) InjectStatusFault(f Fault) {
	r.mu.Lock()
	r.statusFaults = append(r.statusFaults, f)
	r.mu.Unlock()
}

// PatchCount 返回已收到的 PATCH 数量。
func (r *Registry) PatchCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.Patches
}

// PatchBodySizes 返回每次 PATCH 的 body 大小。
func (r *Registry) PatchBodySizes() []int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int64(nil), r.PatchBodies...)
}

// Records 返回请求记录。
func (r *Registry) Records() []RequestRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]RequestRecord(nil), r.Requests...)
}

// ResetStats 清空统计。
func (r *Registry) ResetStats() {
	r.mu.Lock()
	r.Requests = nil
	r.PatchBodies = nil
	r.MaxBodySeen = 0
	r.Patches = 0
	r.FinalPuts = 0
	r.StatusQueries = 0
	r.mu.Unlock()
}

func (r *Registry) handle(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.MaxBodySeen = max(r.MaxBodySeen, int64(len(body)))
	r.mu.Unlock()

	if r.RequireAuth {
		user, pass, ok := req.BasicAuth()
		if !ok || user != r.Username || pass != r.Password {
			if r.BearerMode {
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://auth.example.com/token",service="registry"`)
			} else {
				w.Header().Set("WWW-Authenticate", `Basic realm="zot"`)
			}
			r.record(req, http.StatusUnauthorized, body)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`)
			return
		}
	}

	r.mu.Lock()
	hook := r.Hook
	r.mu.Unlock()
	if hook != nil && hook(w, req) {
		return
	}

	path := req.URL.Path
	switch {
	case path == "/v2/":
		r.record(req, http.StatusOK, body)
		w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
		w.WriteHeader(http.StatusOK)
		return
	case strings.Contains(path, "/blobs/uploads/"):
		r.handleUpload(w, req, body)
		return
	case strings.Contains(path, "/blobs/"):
		r.handleBlob(w, req, body)
		return
	case strings.Contains(path, "/manifests/"):
		r.handleManifest(w, req, body)
		return
	case strings.HasSuffix(path, "/tags/list"):
		r.handleTags(w, req, body)
		return
	case strings.Contains(path, "/referrers/"):
		r.handleReferrers(w, req, body)
		return
	}
	r.record(req, http.StatusNotFound, body)
	w.WriteHeader(http.StatusNotFound)
}

func (r *Registry) record(req *http.Request, status int, body []byte) {
	r.mu.Lock()
	r.recordLocked(req, status, body)
	r.mu.Unlock()
}

// recordLocked 追加记录，调用方必须已持锁。
func (r *Registry) recordLocked(req *http.Request, status int, body []byte) {
	r.Requests = append(r.Requests, RequestRecord{
		Method:        req.Method,
		Path:          req.URL.Path,
		Query:         req.URL.RawQuery,
		Length:        int64(len(body)),
		RangeHd:       req.Header.Get("Content-Range"),
		Status:        status,
		ContentLength: req.ContentLength,
	})
}

func (r *Registry) nextUploadID() string {
	r.nextID++
	return fmt.Sprintf("up-%04d", r.nextID)
}

func (r *Registry) handleUpload(w http.ResponseWriter, req *http.Request, body []byte) {
	// 路径形如 /v2/<repo>/blobs/uploads/<id>
	idx := strings.Index(req.URL.Path, "/blobs/uploads/")
	prefix := req.URL.Path[:idx]
	repo := strings.TrimPrefix(prefix, "/v2/")
	id := strings.TrimPrefix(req.URL.Path[idx+len("/blobs/uploads/"):], "/")

	switch req.Method {
	case http.MethodPost:
		r.handleUploadPost(w, req, repo, body)
		return
	case http.MethodPatch:
		r.handleUploadPatch(w, req, repo, id, body)
		return
	case http.MethodPut:
		r.handleUploadPut(w, req, repo, id, body)
		return
	case http.MethodGet:
		r.handleUploadStatus(w, req, repo, id)
		return
	case http.MethodDelete:
		r.mu.Lock()
		delete(r.uploads, id)
		r.mu.Unlock()
		r.record(req, http.StatusNoContent, body)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	r.record(req, http.StatusMethodNotAllowed, body)
	w.WriteHeader(http.StatusMethodNotAllowed)
}

func (r *Registry) handleUploadPost(w http.ResponseWriter, req *http.Request, repo string, body []byte) {
	r.mu.Lock()
	var fault *Fault
	if len(r.postFaults) > 0 {
		f := r.postFaults[0]
		r.postFaults = r.postFaults[1:]
		fault = &f
	}
	chunkMin := r.ChunkMin
	r.mu.Unlock()

	if fault != nil {
		if fault.Delay > 0 {
			time.Sleep(fault.Delay)
		}
		if fault.Status != 0 {
			r.record(req, fault.Status, body)
			if fault.ConsumeBody {
				io.Copy(io.Discard, req.Body)
			}
			w.WriteHeader(fault.Status)
			return
		}
		if fault.ChunkMin > 0 {
			chunkMin = fault.ChunkMin
		}
		if fault.ForeignLocation {
			r.record(req, http.StatusAccepted, body)
			w.Header().Set("Location", "https://evil.example.com/v2/"+repo+"/blobs/uploads/hijack")
			w.Header().Set("Range", "0-0")
			w.WriteHeader(http.StatusAccepted)
			return
		}
	}

	// mount
	q := req.URL.Query()
	if mount := q.Get("mount"); mount != "" {
		from := q.Get("from")
		r.mu.Lock()
		_, exists := r.blobs[from+"@"+mount]
		if exists {
			// mount 成功后 blob 也存在于目标仓库。
			r.blobs[repo+"@"+mount] = r.blobs[from+"@"+mount]
		}
		r.mu.Unlock()
		if exists {
			r.record(req, http.StatusCreated, body)
			w.Header().Set("Location", "/v2/"+repo+"/blobs/"+mount)
			w.Header().Set("Docker-Content-Digest", mount)
			w.WriteHeader(http.StatusCreated)
			return
		}
		// mount 失败回退到 202
	}

	r.mu.Lock()
	id := r.nextUploadID()
	patchOnly := r.AnnounceChunkMinOnPatchOnly
	up := &Upload{ID: id, Repo: repo, minKnown: chunkMin > 0 && !patchOnly}
	r.uploads[id] = up
	r.recordLocked(req, http.StatusAccepted, body)
	r.mu.Unlock()

	loc := r.location(req, repo, id)
	w.Header().Set("Location", loc)
	w.Header().Set("Range", "0-0")
	w.Header().Set("Docker-Upload-UUID", id)
	w.Header().Set("Content-Length", "0")
	if chunkMin > 0 && !patchOnly {
		w.Header().Set("OCI-Chunk-Min-Length", strconv.FormatInt(chunkMin, 10))
	}
	w.WriteHeader(http.StatusAccepted)
}

func (r *Registry) location(req *http.Request, repo, id string) string {
	base := "/v2/" + repo + "/blobs/uploads/" + id
	r.mu.Lock()
	mode := r.LocationMode
	switch mode {
	case "rotating":
		r.stateSeq++
		seq := r.stateSeq
		r.mu.Unlock()
		return base + "?state=" + strconv.Itoa(seq)
	default:
		r.mu.Unlock()
	}
	switch mode {
	case "absolute":
		return r.Server.URL + base
	case "withquery":
		return base + "?state=signed-token&expires=999"
	default:
		return base
	}
}

// staleLocation 在 rotating 模式下判断写请求是否携带了过期的 Location 版本。
// 状态查询（GET）不校验版本：旧地址仍可用于查询进度，但不能再用于写入。
func (r *Registry) staleLocation(req *http.Request) bool {
	if req.Method == http.MethodGet {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.LocationMode != "rotating" {
		return false
	}
	got, err := strconv.Atoi(req.URL.Query().Get("state"))
	return err != nil || got != r.stateSeq
}

// smallChunkRejected 在严格模式下判断本次 PATCH 是否证明「上一个完整接收的分片」不是末块：
// 若上一个完整分片小于最小值，而如今又来了新的 PATCH，则返回 true。
// 被中断（只接受前缀或丢失响应）的分片不视为完整接收。
// 第二个返回值是会话当前已接收的字节数。
func (r *Registry) smallChunkRejected(up *Upload) (bool, int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.EnforceChunkMin || r.ChunkMin <= 0 || up == nil {
		return false, 0
	}
	return up.lastPatchLen > 0 && up.lastPatchLen < r.ChunkMin, int64(len(up.data))
}

func (r *Registry) handleUploadPatch(w http.ResponseWriter, req *http.Request, repo, id string, body []byte) {
	r.mu.Lock()
	up, ok := r.uploads[id]
	var fault *Fault
	if len(r.patchFaults) > 0 {
		f := r.patchFaults[0]
		r.patchFaults = r.patchFaults[1:]
		fault = &f
	}
	r.Patches++
	r.PatchBodies = append(r.PatchBodies, int64(len(body)))
	r.mu.Unlock()

	if !ok {
		r.record(req, http.StatusNotFound, body)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.staleLocation(req) {
		r.record(req, http.StatusBadRequest, body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"errors":[{"code":"BLOB_UPLOAD_UNKNOWN","message":"stale upload location"}]}`)
		return
	}
	if rejected, size := r.smallChunkRejected(up); rejected {
		r.record(req, http.StatusRequestedRangeNotSatisfiable, body)
		w.Header().Set("Range", fmt.Sprintf("0-%d", max(size-1, 0)))
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return
	}
	if fault != nil {
		if fault.Delay > 0 {
			time.Sleep(fault.Delay)
		}
		if fault.ConsumeBody {
			// 模拟「已写入但响应丢失」：先落盘再断连。
			r.mu.Lock()
			up.data = append(up.data, body...)
			r.mu.Unlock()
		}
		if fault.DropResponse {
			r.record(req, 0, body)
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					conn.Close()
					return
				}
			}
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if fault.AcceptPrefix > 0 {
			r.mu.Lock()
			prefix := fault.AcceptPrefix
			if prefix > int64(len(body)) {
				prefix = int64(len(body))
			}
			up.data = append(up.data, body[:prefix]...)
			// 被中断的分片不算完整接收，不参与最小分片的严格校验。
			up.lastPatchLen = 0
			size := int64(len(up.data))
			r.recordLocked(req, http.StatusAccepted, body[:prefix])
			r.mu.Unlock()
			w.Header().Set("Location", r.location(req, repo, id))
			w.Header().Set("Range", fmt.Sprintf("0-%d", size-1))
			w.Header().Set("Docker-Upload-UUID", id)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if fault.MessyRange != "" {
			r.record(req, http.StatusAccepted, body)
			w.Header().Set("Location", r.location(req, repo, id))
			w.Header().Set("Range", fault.MessyRange)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if fault.Status != 0 {
			r.record(req, fault.Status, body)
			w.WriteHeader(fault.Status)
			return
		}
	}

	// 校验 Content-Range
	cr := req.Header.Get("Content-Range")
	if cr != "" {
		startStr, endStr, ok := strings.Cut(cr, "-")
		if !ok {
			r.record(req, http.StatusRequestedRangeNotSatisfiable, body)
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		start, err1 := strconv.ParseInt(strings.TrimSpace(startStr), 10, 64)
		end, err2 := strconv.ParseInt(strings.TrimSpace(endStr), 10, 64)
		if err1 != nil || err2 != nil || end-start+1 != int64(len(body)) {
			r.record(req, http.StatusRequestedRangeNotSatisfiable, body)
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		r.mu.Lock()
		current := int64(len(up.data))
		r.mu.Unlock()
		if start != current {
			r.record(req, http.StatusRequestedRangeNotSatisfiable, body)
			w.Header().Set("Range", fmt.Sprintf("0-%d", max(current-1, 0)))
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
	}

	r.mu.Lock()
	up.data = append(up.data, body...)
	// 只有在最小分片要求已经公布之后完整接收的分片，才参与严格校验。
	if up.minKnown {
		up.lastPatchLen = int64(len(body))
	}
	up.minKnown = true
	announce := r.AnnounceChunkMinOnPatchOnly && r.ChunkMin > 0
	size := int64(len(up.data))
	r.recordLocked(req, http.StatusAccepted, body)
	r.mu.Unlock()

	loc := r.location(req, repo, id)
	w.Header().Set("Location", loc)
	w.Header().Set("Range", fmt.Sprintf("0-%d", size-1))
	w.Header().Set("Docker-Upload-UUID", id)
	w.Header().Set("Content-Length", "0")
	if announce {
		r.mu.Lock()
		minLen := r.ChunkMin
		r.mu.Unlock()
		w.Header().Set("OCI-Chunk-Min-Length", strconv.FormatInt(minLen, 10))
	}
	w.WriteHeader(http.StatusAccepted)
}

func (r *Registry) handleUploadPut(w http.ResponseWriter, req *http.Request, repo, id string, body []byte) {
	r.mu.Lock()
	up, ok := r.uploads[id]
	var fault *Fault
	if len(r.putFaults) > 0 {
		f := r.putFaults[0]
		r.putFaults = r.putFaults[1:]
		fault = &f
	}
	r.FinalPuts++
	r.mu.Unlock()

	if !ok {
		r.record(req, http.StatusNotFound, body)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.staleLocation(req) {
		r.record(req, http.StatusBadRequest, body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"errors":[{"code":"BLOB_UPLOAD_UNKNOWN","message":"stale upload location"}]}`)
		return
	}
	if fault != nil {
		if fault.Delay > 0 {
			time.Sleep(fault.Delay)
		}
		if fault.CommitBeforeDrop {
			// 模拟「最终 PUT 已提交但响应丢失」：先按成功路径落盘并关闭会话，再断连。
			dgst := req.URL.Query().Get("digest")
			if req.Header.Get("Content-Length") != "" && len(body) > 0 {
				r.mu.Lock()
				up.data = append(up.data, body...)
				r.mu.Unlock()
			}
			r.mu.Lock()
			r.blobs[repo+"@"+dgst] = append([]byte(nil), up.data...)
			delete(r.uploads, id)
			r.recordLocked(req, http.StatusCreated, body)
			r.mu.Unlock()
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					conn.Close()
					return
				}
			}
			return
		}
		if fault.DropResponse {
			r.record(req, 0, body)
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					conn.Close()
					return
				}
			}
		}
		if fault.Status != 0 {
			r.record(req, fault.Status, body)
			w.WriteHeader(fault.Status)
			return
		}
	}

	dgst := req.URL.Query().Get("digest")
	if dgst == "" {
		r.record(req, http.StatusBadRequest, body)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if req.Header.Get("Content-Length") != "" && len(body) > 0 {
		// 允许带 body 的 PUT：按 Content-Range 追加。
		r.mu.Lock()
		up.data = append(up.data, body...)
		r.mu.Unlock()
	}

	sum := sha256.Sum256(up.data)
	actual := "sha256:" + hex.EncodeToString(sum[:])
	if dgst != actual {
		r.record(req, http.StatusBadRequest, body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"errors":[{"code":"DIGEST_INVALID","message":"provided digest did not match uploaded content"}]}`)
		return
	}
	r.mu.Lock()
	r.blobs[repo+"@"+dgst] = append([]byte(nil), up.data...)
	delete(r.uploads, id)
	r.recordLocked(req, http.StatusCreated, body)
	r.mu.Unlock()

	w.Header().Set("Location", "/v2/"+repo+"/blobs/"+dgst)
	w.Header().Set("Docker-Content-Digest", dgst)
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
}

func (r *Registry) handleUploadStatus(w http.ResponseWriter, req *http.Request, repo, id string) {
	r.mu.Lock()
	up, ok := r.uploads[id]
	var fault *Fault
	if len(r.statusFaults) > 0 {
		f := r.statusFaults[0]
		r.statusFaults = r.statusFaults[1:]
		fault = &f
	}
	r.StatusQueries++
	size := int64(0)
	if ok {
		size = int64(len(up.data))
	}
	r.recordLocked(req, http.StatusNoContent, nil)
	r.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if fault != nil {
		if fault.Delay > 0 {
			time.Sleep(fault.Delay)
		}
		if fault.DropResponse {
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					conn.Close()
					return
				}
			}
		}
		if fault.Status != 0 {
			w.WriteHeader(fault.Status)
			return
		}
	}
	rangeEnd := "0-0"
	if size > 0 {
		rangeEnd = fmt.Sprintf("0-%d", size-1)
	}
	w.Header().Set("Location", r.location(req, repo, id))
	w.Header().Set("Range", rangeEnd)
	w.Header().Set("Docker-Upload-UUID", id)
	w.WriteHeader(http.StatusNoContent)
}

func (r *Registry) handleBlob(w http.ResponseWriter, req *http.Request, body []byte) {
	idx := strings.Index(req.URL.Path, "/blobs/")
	repo := strings.TrimPrefix(req.URL.Path[:idx], "/v2/")
	dgst := req.URL.Path[idx+len("/blobs/"):]

	r.mu.Lock()
	data, ok := r.blobs[repo+"@"+dgst]
	r.recordLocked(req, http.StatusOK, nil)
	r.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	switch req.Method {
	case http.MethodHead:
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("Docker-Content-Digest", dgst)
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("Docker-Content-Digest", dgst)
		w.Header().Set("Content-Type", "application/octet-stream")
		if rangeHdr := req.Header.Get("Range"); rangeHdr != "" {
			// 支持单区间 bytes=start-end
			var start, end int64
			if _, err := fmt.Sscanf(rangeHdr, "bytes=%d-%d", &start, &end); err == nil {
				if start < int64(len(data)) {
					if end >= int64(len(data)) {
						end = int64(len(data)) - 1
					}
					chunk := data[start : end+1]
					w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
					w.Header().Set("Content-Length", strconv.Itoa(len(chunk)))
					w.WriteHeader(http.StatusPartialContent)
					_, _ = w.Write(chunk)
					return
				}
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (r *Registry) handleManifest(w http.ResponseWriter, req *http.Request, body []byte) {
	idx := strings.Index(req.URL.Path, "/manifests/")
	repo := strings.TrimPrefix(req.URL.Path[:idx], "/v2/")
	ref := req.URL.Path[idx+len("/manifests/"):]

	switch req.Method {
	case http.MethodPut:
		sum := sha256.Sum256(body)
		dgst := "sha256:" + hex.EncodeToString(sum[:])
		ct := req.Header.Get("Content-Type")
		r.mu.Lock()
		r.manifests[repo+"@"+ref] = manifestEntry{body: body, contentType: ct, digest: dgst}
		r.manifests[repo+"@"+dgst] = manifestEntry{body: body, contentType: ct, digest: dgst}
		r.recordLocked(req, http.StatusCreated, body)
		r.mu.Unlock()
		w.Header().Set("Location", "/v2/"+repo+"/manifests/"+dgst)
		w.Header().Set("Docker-Content-Digest", dgst)
		w.WriteHeader(http.StatusCreated)
	case http.MethodGet, http.MethodHead:
		r.mu.Lock()
		m, ok := r.manifests[repo+"@"+ref]
		r.recordLocked(req, http.StatusOK, nil)
		r.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if req.Method == http.MethodHead {
			w.Header().Set("Content-Type", m.contentType)
			w.Header().Set("Content-Length", strconv.Itoa(len(m.body)))
			w.Header().Set("Docker-Content-Digest", m.digest)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", m.contentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(m.body)))
		w.Header().Set("Docker-Content-Digest", m.digest)
		w.Header().Set("ETag", `"`+m.digest+`"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(m.body)
	case http.MethodDelete:
		r.mu.Lock()
		delete(r.manifests, repo+"@"+ref)
		r.record(req, http.StatusAccepted, nil)
		r.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (r *Registry) handleTags(w http.ResponseWriter, req *http.Request, body []byte) {
	repo := strings.TrimSuffix(strings.TrimPrefix(req.URL.Path, "/v2/"), "/tags/list")
	r.mu.Lock()
	tags := make([]string, 0)
	for k := range r.manifests {
		prefix := repo + "@"
		if strings.HasPrefix(k, prefix) && !strings.HasPrefix(strings.TrimPrefix(k, prefix), "sha256:") {
			tags = append(tags, strings.TrimPrefix(k, prefix))
		}
	}
	r.recordLocked(req, http.StatusOK, nil)
	r.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"name": repo, "tags": tags})
}

func (r *Registry) handleReferrers(w http.ResponseWriter, req *http.Request, body []byte) {
	r.record(req, http.StatusOK, nil)
	w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`)
}

func max(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
