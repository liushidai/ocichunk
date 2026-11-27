// Package upload 实现 OCI 分片上传会话状态机。
package upload

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/liushidai/ocichunk/internal/digest"
)

// State 是会话状态。
type State string

const (
	StateNew        State = "NEW"
	StateOpen       State = "OPEN"
	StateStreaming  State = "STREAMING"
	StateReconcile  State = "RECONCILE"
	StateFinalizing State = "FINALIZING"
	StateComplete   State = "COMPLETE"
	StateFailed     State = "FAILED"
	StateCancelled  State = "CANCELLED"
	StateExpired    State = "EXPIRED"
)

// Terminal 返回状态是否已终止。
func (s State) Terminal() bool {
	switch s {
	case StateComplete, StateFailed, StateCancelled, StateExpired:
		return true
	}
	return false
}

var (
	// ErrNotFound 表示本地会话不存在（可能已过期或从未创建）。
	ErrNotFound = errors.New("上传会话不存在或已过期")
	// ErrConflict 表示会话被并发请求占用。
	ErrConflict = errors.New("上传会话正在处理其他请求")
	// ErrExpired 表示会话因空闲超时被回收。
	ErrExpired = errors.New("上传会话已过期")
	// ErrClosed 表示会话已终止。
	ErrClosed = errors.New("上传会话已终止")
	// ErrOffsetMismatch 表示客户端偏移与代理确认偏移不一致。
	ErrOffsetMismatch = errors.New("客户端偏移与会话确认偏移不一致")
	// ErrClientBodyTruncated 表示客户端请求体在声明长度内提前结束，或读取失败。
	// 残缺的尾块不得被当作正常数据转发。
	ErrClientBodyTruncated = errors.New("客户端请求体不完整")
)

// Snapshot 是会话的无锁只读副本，用于日志、状态查询与测试。
type Snapshot struct {
	ID           string
	Repo         string
	AuthSubject  string
	State        State
	UpstreamURL  string
	UpstreamUUID string
	Confirmed    int64
	// Pending 是暂存尾部的字节数：已由代理接收、但尚未发往上游的请求数据
	// （所在请求未结束整个 Blob，且长度小于上游最小分片要求）。
	Pending    int64
	ChunkMin   int64
	Digest     string
	ErrMessage string
	CreatedAt  time.Time
	LastUsedAt time.Time
	HashAlg    string
	HashUsable bool
}

// Session 是内存中的一次分片上传会话。
//
// 并发模型：
//   - Manager 用 map + busy 标志保证同一会话同一时刻只有一个请求在推进；
//   - Session 自身用 mu 保护可变字段，保证日志、janitor 与 Lookup 读取时无数据竞争；
//   - 任何方法都不会反向获取 Manager 的锁，因此不会死锁。
type Session struct {
	mu sync.Mutex

	id          string
	repo        string
	authSubject string

	state        State
	upstreamURL  string
	upstreamUUID string
	confirmed    int64
	chunkMin     int64
	digestValue  string
	errMessage   string

	createdAt time.Time
	lastUsed  time.Time

	hasher   hash.Hash
	hashAlg  string
	hashed   int64
	hashLost bool
	// fullStream 表示从第 0 字节到当前的全部字节都由本进程观察到，
	// 且调用方已声明本次请求就是完整流。只有此时才允许代理附加 digest 校验。
	// 会话式 PATCH/PUT 无法确认总长度，必须交给上游校验。
	fullStream bool

	// pending 是暂存的上传尾部：所在请求不结束整个 Blob，且长度小于上游最小分片要求，
	// 因而不能作为独立分片发往上游的数据。它已由代理接收，会在下一次请求体之前发送；
	// 不计入 confirmed（confirmed 始终只记录上游真实确认的字节数）。
	// 会话被独占期间只有持有者读写它；其他读取方只通过 Snapshot 访问。
	pending []byte

	busy bool
}

// State 返回当前状态。
func (s *Session) CurrentState() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *Session) busy_() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.busy
}

func (s *Session) setBusy(v bool) {
	s.mu.Lock()
	s.busy = v
	s.mu.Unlock()
}

// NewSession 构造会话。id 为随机本地标识。
func NewSession(id, repo, authSubject string) *Session {
	now := time.Now()
	s := &Session{
		id:          id,
		repo:        repo,
		authSubject: authSubject,
		state:       StateNew,
		createdAt:   now,
		lastUsed:    now,
	}
	s.resetHasherLocked("sha256")
	return s
}

func (s *Session) resetHasherLocked(alg string) {
	switch alg {
	case "sha512":
		s.hasher = sha512.New()
	case "sha256":
		s.hasher = sha256.New()
	default:
		s.hasher = nil
	}
	s.hashAlg = alg
	s.hashed = 0
	s.hashLost = s.hasher == nil
}

// ID 是不可变字段，无需加锁。
func (s *Session) ID() string { return s.id }

// Repo 是不可变字段，无需加锁。
func (s *Session) Repo() string { return s.repo }

// AuthSubject 是不可变字段，无需加锁。
func (s *Session) AuthSubject() string { return s.authSubject }

// LocalUUID 返回对外暴露的 UUID（与本地 ID 一致）。
func (s *Session) LocalUUID() string { return s.id }

// Snapshot 返回当前状态副本。
func (s *Session) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Snapshot{
		ID:           s.id,
		Repo:         s.repo,
		AuthSubject:  s.authSubject,
		State:        s.state,
		UpstreamURL:  s.upstreamURL,
		UpstreamUUID: s.upstreamUUID,
		Confirmed:    s.confirmed,
		Pending:      int64(len(s.pending)),
		ChunkMin:     s.chunkMin,
		Digest:       s.digestValue,
		ErrMessage:   s.errMessage,
		CreatedAt:    s.createdAt,
		LastUsedAt:   s.lastUsed,
		HashAlg:      s.hashAlg,
		HashUsable:   s.fullStream && s.hasher != nil && !s.hashLost && s.hashed == s.confirmed,
	}
}

// Touch 更新最近使用时间。
func (s *Session) Touch() {
	s.mu.Lock()
	s.lastUsed = time.Now()
	s.mu.Unlock()
}

// SetState 更新状态。终止状态会记录脱敏原因。
func (s *Session) SetState(state State, errMessage string) {
	s.mu.Lock()
	s.state = state
	if errMessage != "" {
		s.errMessage = errMessage
	}
	s.lastUsed = time.Now()
	s.mu.Unlock()
}

// MarkOpen 把会话置为空闲可写状态：NEW 或 STREAMING -> OPEN。
// 请求结束（无论成功、客户端中断还是读取失败）后调用，表示当前没有请求在推进；
// RECONCILE / FAILED / FINALIZING 等状态保持不变。
func (s *Session) MarkOpen() {
	s.mu.Lock()
	if s.state == StateNew || s.state == StateStreaming {
		s.state = StateOpen
	}
	s.lastUsed = time.Now()
	s.mu.Unlock()
}

// MarkStreaming 把 OPEN 推进到 STREAMING。
func (s *Session) MarkStreaming() {
	s.mu.Lock()
	if s.state == StateOpen || s.state == StateReconcile {
		s.state = StateStreaming
	}
	s.lastUsed = time.Now()
	s.mu.Unlock()
}

// SetUpstream 记录上游最新 Location 与 UUID。
func (s *Session) SetUpstream(url, uuid string) {
	s.mu.Lock()
	s.upstreamURL = url
	if uuid != "" {
		s.upstreamUUID = uuid
	}
	s.lastUsed = time.Now()
	s.mu.Unlock()
}

// SetChunkMin 记录上游最小分片要求。
func (s *Session) SetChunkMin(n int64) {
	if n <= 0 {
		return
	}
	s.mu.Lock()
	if n > s.chunkMin {
		s.chunkMin = n
	}
	s.mu.Unlock()
}

// SetDigest 记录最终 digest。若算法与当前哈希器不符，则停止可验证哈希。
func (s *Session) SetDigest(d digest.Digest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.digestValue = d.String()
	if s.hasher != nil && d.Algorithm != s.hashAlg {
		// 只有完整流可观察时才可能校验；算法不匹配时明确放弃校验。
		s.hasher = nil
		s.hashLost = true
	}
}

// SetHashAlg 在创建会话时按已知 digest 选择哈希算法。
func (s *Session) SetHashAlg(alg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.confirmed != 0 || s.hashed != 0 {
		// 已有数据流过，不再更改。
		return
	}
	s.resetHasherLocked(alg)
}

// HashBytes 把已确认的字节按顺序喂给哈希器。
// offset 必须等于当前已哈希字节数，否则说明中间存在未观察字节，永久放弃校验。
func (s *Session) HashBytes(offset int64, b []byte) {
	if len(b) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hasher == nil || s.hashLost {
		return
	}
	if offset != s.hashed {
		s.hasher = nil
		s.hashLost = true
		return
	}
	_, _ = s.hasher.Write(b)
	s.hashed += int64(len(b))
}

// MarkFullStream 声明从 0 到当前确认偏移的所有字节都由本进程观察到，
// 且已完整结束。之后才允许代理自行校验 digest。
func (s *Session) MarkFullStream() {
	s.mu.Lock()
	s.fullStream = true
	s.mu.Unlock()
}

// AbandonHash 表示本次请求无法继续维护完整哈希（如客户端中断在未确认区间）。
func (s *Session) AbandonHash() {
	s.mu.Lock()
	s.hasher = nil
	s.hashLost = true
	s.mu.Unlock()
}

// Confirm 把已确认偏移推进到 n，并保证不回退。
func (s *Session) Confirm(n int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n < s.confirmed {
		return fmt.Errorf("上游确认偏移回退: %d < %d", n, s.confirmed)
	}
	s.confirmed = n
	s.lastUsed = time.Now()
	return nil
}

// ClientOffset 返回应向客户端公布的进度：上游已确认的字节数加上暂存尾部。
//
// 暂存尾部由代理负责在后续请求中发送，对客户端而言等同于「已被接收」。把它计入公布
// 进度后，顺序追加的客户端（无论是否携带 Content-Range）与按 Range 续传的客户端得到
// 的偏移一致，都不需要重发这段数据。
func (s *Session) ClientOffset() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.confirmed + int64(len(s.pending))
}

// ConfirmedOffset 返回上游真实确认的字节数（不含暂存尾部）。构造上游 PATCH 的
// Content-Range、核对上游状态时必须使用它，而不是 ClientOffset。
func (s *Session) ConfirmedOffset() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.confirmed
}

// PendingBytes 返回暂存尾部的副本，不清空。
func (s *Session) PendingBytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.pending...)
}

// SetPending 用 b 的副本替换暂存尾部；b 为空时清空。b 为 nil 或长度为 0 时释放暂存内存。
func (s *Session) SetPending(b []byte) {
	s.mu.Lock()
	if len(b) == 0 {
		s.pending = nil
	} else {
		s.pending = append(s.pending[:0], b...)
	}
	s.mu.Unlock()
}

// ErrProgressConflict 表示上游报告的进度与本地记录矛盾（回退，或在存在暂存尾部时超前）。
// 此时无法安全恢复，绝不能把过时的偏移当作真实进度返回给客户端。
var ErrProgressConflict = errors.New("上游进度与本地记录冲突")

// ApplyUpstreamStatus 用一次成功的上游状态查询修正本地确认偏移。
//
//   - 上游只报告 `0-0`（0 与 1 字节有歧义）：本地记录不超过 1 字节则与之一致，保持
//     本地记录；本地记录更多说明上游数据已丢失，属于进度冲突；
//   - 上游确认偏移小于本地记录：进度回退，冲突；
//   - 存在暂存尾部时，本地记录必须与上游完全一致（暂存尾部只会出现在所有已发送字节
//     均已确认之后），上游超前同样视为冲突；
//   - 其余情况接受上游的更大偏移（例如此前某次 PATCH 已写入但响应丢失）。
//
// 返回 ErrProgressConflict 时调用方必须让会话失败并明确告知客户端，不得返回旧 Range。
func (s *Session) ApplyUpstreamStatus(confirmed int64, ambiguous bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case ambiguous:
		if s.confirmed > 1 {
			return fmt.Errorf("%w: 上游至多 1 字节，本地已确认 %d 字节", ErrProgressConflict, s.confirmed)
		}
		return nil
	case confirmed < s.confirmed:
		return fmt.Errorf("%w: 上游 %d 字节，本地已确认 %d 字节", ErrProgressConflict, confirmed, s.confirmed)
	case confirmed > s.confirmed && len(s.pending) > 0:
		return fmt.Errorf("%w: 存在 %d 字节暂存尾部时上游进度超前（%d > %d）",
			ErrProgressConflict, len(s.pending), confirmed, s.confirmed)
	}
	s.confirmed = confirmed
	s.lastUsed = time.Now()
	return nil
}

// VerifyDigest 校验整个流的哈希。第二个返回值表示是否具备校验能力。
func (s *Session) VerifyDigest(expected digest.Digest) (bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// 只有完整流可观察时才允许校验：否则可能把「尚未传完」误判为 digest 不符。
	if !s.fullStream {
		return false, false
	}
	if s.hasher == nil || s.hashLost {
		return false, false
	}
	if expected.Algorithm != s.hashAlg {
		return false, false
	}
	if s.hashed != s.confirmed {
		return false, false
	}
	sum := s.hasher.Sum(nil)
	return hex.EncodeToString(sum) == expected.Hex, true
}

// ---------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------

// Manager 管理会话生命周期、TTL 与并发。
type Manager struct {
	mu          sync.Mutex
	sessions    map[string]*Session
	maxSessions int
	idleTimeout time.Duration
	now         func() time.Time

	closed chan struct{}
	once   sync.Once
	// stats
	chunks int64
	bytes  int64
}

// NewManager 创建会话管理器。
func NewManager(maxSessions int, idleTimeout time.Duration) *Manager {
	return &Manager{
		sessions:    make(map[string]*Session),
		maxSessions: maxSessions,
		idleTimeout: idleTimeout,
		now:         time.Now,
		closed:      make(chan struct{}),
	}
}

// Start 启动后台回收协程。
func (m *Manager) Start() {
	go m.janitor()
}

// Close 停止回收协程。
func (m *Manager) Close() {
	m.once.Do(func() { close(m.closed) })
}

func (m *Manager) janitor() {
	interval := m.idleTimeout / 4
	if interval < time.Second {
		interval = time.Second
	}
	if interval > time.Minute {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-m.closed:
			return
		case <-t.C:
			m.expireIdle()
		}
	}
}

func (m *Manager) expireIdle() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for id, s := range m.sessions {
		snap := s.Snapshot()
		if snap.State.Terminal() {
			delete(m.sessions, id)
			continue
		}
		// 正在处理请求的会话不能按空闲回收：它可能在等待慢速客户端或上游重试。
		if s.busy_() {
			continue
		}
		if now.Sub(snap.LastUsedAt) > m.idleTimeout {
			s.SetState(StateExpired, "")
			delete(m.sessions, id)
		}
	}
}

// Create 注册一个新会话。达到上限时尝试回收最久未用的空闲会话，仍无槽位则拒绝。
func (m *Manager) Create(s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.sessions[s.ID()]; exists {
		return ErrConflict
	}
	if len(m.sessions) >= m.maxSessions && !m.evictOldestLocked() {
		return fmt.Errorf("上传会话数量已达上限 %d", m.maxSessions)
	}
	m.sessions[s.ID()] = s
	return nil
}

// Reserve 预留会话槽位：与 Create 相同的容量判定，但预留期间把会话标记为占用。
//
// 用途是在创建上游会话**之前**先占住本地名额：容量淘汰与空闲回收都会跳过占用中的
// 会话，预留不会被并发请求挤掉；若本地名额已满则直接拒绝，不会先在上游留下一个
// 无人认领的会话。调用方必须在接管上游会话成功后调用 Unreserve，失败时调用 Remove。
func (m *Manager) Reserve(s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.sessions[s.ID()]; exists {
		return ErrConflict
	}
	if len(m.sessions) >= m.maxSessions && !m.evictOldestLocked() {
		return fmt.Errorf("上传会话数量已达上限 %d", m.maxSessions)
	}
	s.setBusy(true)
	m.sessions[s.ID()] = s
	return nil
}

// Unreserve 结束预留：会话变为可被后续请求获取的普通会话，不从表中移除。
func (m *Manager) Unreserve(s *Session) {
	s.setBusy(false)
}

// evictOldestLocked 淘汰最久未用的非终止、未被占用的会话；全部被占用时返回 false。
func (m *Manager) evictOldestLocked() bool {
	var oldest *Session
	var oldestAt time.Time
	for _, s := range m.sessions {
		snap := s.Snapshot()
		if snap.State.Terminal() {
			// 终止态会话已不可用，直接回收（若仍被占用，其请求已在收尾）。
			delete(m.sessions, s.ID())
			return true
		}
		// 正在处理请求的会话不能淘汰，否则该请求后续的 PUT 会得到 404。
		if s.busy_() {
			continue
		}
		if oldest == nil || snap.LastUsedAt.Before(oldestAt) {
			oldest = s
			oldestAt = snap.LastUsedAt
		}
	}
	if oldest == nil {
		return false
	}
	oldest.SetState(StateExpired, "")
	delete(m.sessions, oldest.ID())
	return true
}

// Acquire 取出会话并独占。调用方必须调用 Release。
func (m *Manager) Acquire(id string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return nil, ErrNotFound
	}
	if s.busy_() {
		return nil, ErrConflict
	}
	if s.CurrentState() == StateExpired {
		return nil, ErrExpired
	}
	snap := s.Snapshot()
	if snap.State.Terminal() {
		return nil, ErrClosed
	}
	if m.now().Sub(snap.LastUsedAt) > m.idleTimeout {
		s.SetState(StateExpired, "")
		delete(m.sessions, id)
		return nil, ErrExpired
	}
	s.setBusy(true)
	return s, nil
}

// Release 释放独占。finish 为 true 或会话已终止时从表中移除。
func (m *Manager) Release(s *Session, finish bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s.setBusy(false)
	s.Touch()
	if finish || s.CurrentState().Terminal() {
		delete(m.sessions, s.ID())
	}
}

// Remove 显式删除会话（取消上传）。
func (m *Manager) Remove(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
}

// Lookup 只读查询会话快照。
func (m *Manager) Lookup(id string) (Snapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return Snapshot{}, false
	}
	return s.Snapshot(), true
}

// Len 返回当前会话数量。
func (m *Manager) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

// RecordProgress 累计统计。
func (m *Manager) RecordProgress(chunks, bytes int64) {
	m.mu.Lock()
	m.chunks += chunks
	m.bytes += bytes
	m.mu.Unlock()
}

// Stats 返回运行期统计。
type Stats struct {
	Sessions int
	Chunks   int64
	Bytes    int64
}

// Stats 读取统计。
func (m *Manager) Stats() Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Stats{Sessions: len(m.sessions), Chunks: m.chunks, Bytes: m.bytes}
}

// ---------------------------------------------------------------------------
// 偏移与 Range 处理
// ---------------------------------------------------------------------------

// ParseUpstreamRange 解析上游 PATCH 响应中的 Range 头，返回已确认字节数。
//
// previous 是本块发送前的确认偏移，sentLen 是本块字节数。
// ambiguous=true 表示无法从响应头判断真实进度（例如空会话的 0-0），
// 调用方必须改为查询上传状态，不能直接当作已写 1 字节。
func ParseUpstreamRange(header string, previous, sentLen int64) (n int64, ambiguous bool, err error) {
	if strings.TrimSpace(header) == "" {
		return previous, true, nil
	}
	r, err := digest.ParseRangeHeader(header)
	if err != nil {
		return previous, true, err
	}
	n = r.End + 1
	if r.Start == 0 && r.End == 0 && previous == 0 && sentLen != 1 {
		// 空会话歧义：不能认为写入了 1 字节。
		return previous, true, nil
	}
	if n < previous {
		return previous, false, fmt.Errorf("上游确认偏移回退: %d < %d", n, previous)
	}
	if n > previous+sentLen {
		return previous, false, fmt.Errorf("上游确认偏移超出已发送范围: %d > %d+%d", n, previous, sentLen)
	}
	return n, false, nil
}

// ParseUploadStatus 解析 GET 上传状态响应。
// Range `0-0` 在空会话与 1 字节会话间存在歧义，因此 ambiguous=true，
// 由调用方结合本地已知状态判断。
func ParseUploadStatus(resp *http.Response) (confirmed int64, ambiguous bool, location string, err error) {
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return 0, false, "", fmt.Errorf("上传状态查询返回 %d", resp.StatusCode)
	}
	location = resp.Header.Get("Location")
	h := resp.Header.Get("Range")
	if strings.TrimSpace(h) == "" {
		return 0, false, location, nil
	}
	r, err := digest.ParseRangeHeader(h)
	if err != nil {
		return 0, false, location, err
	}
	if r.End == 0 {
		return 0, true, location, nil
	}
	return r.End + 1, false, location, nil
}

// FormatRange 生成上游 PATCH 的 Content-Range（闭区间，无 bytes= 前缀）。
func FormatRange(start, length int64) string {
	if length <= 0 {
		return ""
	}
	return strconv.FormatInt(start, 10) + "-" + strconv.FormatInt(start+length-1, 10)
}

// FormatClientRange 生成返回给客户端的 Range（`0-<end>`）。
func FormatClientRange(confirmed int64) string {
	if confirmed <= 0 {
		return "0-0"
	}
	return "0-" + strconv.FormatInt(confirmed-1, 10)
}

// ErrChunkTooSmall 表示上游最小分片要求超出代理安全上限。
var ErrChunkTooSmall = errors.New("上游 OCI-Chunk-Min-Length 超过代理安全上限")

// CheckChunkMin 校验上游最小分片要求是否可满足。
func CheckChunkMin(minLen, maxRequest int64) error {
	if minLen <= 0 {
		return nil
	}
	if minLen > maxRequest {
		return fmt.Errorf("%w: 上游要求 %d，代理上限 %d", ErrChunkTooSmall, minLen, maxRequest)
	}
	return nil
}

// BodyReader 提供带上限的分块读取。
type BodyReader struct {
	r       io.Reader
	maxRead int64
}

// NewBodyReader 包装客户端 body。
func NewBodyReader(r io.Reader, maxRead int64) *BodyReader {
	return &BodyReader{r: r, maxRead: maxRead}
}

// ReadChunk 读取最多 min(len(dst), maxRead) 字节。
//
// 返回值语义（规格 7.2：正确区分 EOF、UnexpectedEOF 与真实读错误）：
//   - (n, nil)：读满一块，后面可能还有数据；
//   - (0, io.EOF)：请求体已干净结束；
//   - (n>0, io.EOF)：正常尾块（不足一块但干净结束），调用方按 n>0 处理；
//   - (n, 其他错误)：请求体截断（io.ErrUnexpectedEOF，即客户端声明的长度没有传完）
//     或真实读错误。此时已读到的 n 字节是残缺数据，调用方不得转发。
func (b *BodyReader) ReadChunk(dst []byte) (int, error) {
	limit := len(dst)
	if b.maxRead > 0 && b.maxRead < int64(limit) {
		limit = int(b.maxRead)
	}
	n := 0
	empty := 0
	for n < limit {
		m, err := b.r.Read(dst[n:limit])
		n += m
		if err != nil {
			return n, err
		}
		if m == 0 {
			// 防御持续返回 (0, nil) 的 reader，避免空转（与 io.ReadAtLeast 的处理一致）。
			empty++
			if empty >= 100 {
				return n, io.ErrNoProgress
			}
		} else {
			empty = 0
		}
	}
	return n, nil
}
