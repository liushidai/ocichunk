package upload

import (
	"errors"
	"testing"
	"time"
)

// TestPendingTailAccounting（复审一 问题 3）：暂存尾部不计入上游确认偏移，
// 但计入对客户端公布的进度。
func TestPendingTailAccounting(t *testing.T) {
	s := NewSession("id", "repo", "subj")
	if err := s.Confirm(128); err != nil {
		t.Fatal(err)
	}
	s.SetPending([]byte("tail"))
	if got := s.ConfirmedOffset(); got != 128 {
		t.Fatalf("暂存尾部不得计入上游确认偏移，实际 %d", got)
	}
	if got := s.ClientOffset(); got != 132 {
		t.Fatalf("客户端可见进度应为 132，实际 %d", got)
	}
	snap := s.Snapshot()
	if snap.Pending != 4 || snap.Confirmed != 128 {
		t.Fatalf("快照应为 Confirmed=128 Pending=4，实际 %d/%d", snap.Confirmed, snap.Pending)
	}

	// SetPending 存入副本：调用方修改原切片不影响暂存数据。
	buf := []byte("abc")
	s.SetPending(buf)
	buf[0] = 'x'
	if got := string(s.PendingBytes()); got != "abc" {
		t.Fatalf("暂存尾部应为副本，实际 %q", got)
	}
	s.SetPending(nil)
	if s.ClientOffset() != 128 || s.Snapshot().Pending != 0 {
		t.Fatal("清空暂存尾部后进度应回到上游确认偏移")
	}
}

// newConfirmed 构造一个已确认 confirmed 字节、带 pending 暂存尾部的会话。
func newConfirmed(confirmed int64, pending []byte) *Session {
	s := NewSession("id", "repo", "subj")
	_ = s.Confirm(confirmed)
	s.SetPending(pending)
	return s
}

// TestApplyUpstreamStatus（复审二 问题 11）：状态查询必须识别进度回退并报错，
// 不得静默保留旧偏移。
func TestApplyUpstreamStatus(t *testing.T) {
	// 上游回退：必须报冲突，且本地偏移保持不变。
	s := newConfirmed(8, nil)
	err := s.ApplyUpstreamStatus(4, false)
	if !errors.Is(err, ErrProgressConflict) {
		t.Fatalf("上游回退应报进度冲突，实际 %v", err)
	}
	if s.ConfirmedOffset() != 8 {
		t.Fatalf("冲突时不得改写本地偏移，实际 %d", s.ConfirmedOffset())
	}

	// 上游超前（此前 PATCH 已写入但响应丢失）：接受上游进度。
	s = newConfirmed(4, nil)
	if err := s.ApplyUpstreamStatus(9, false); err != nil {
		t.Fatalf("应接受上游的更大偏移: %v", err)
	}
	if s.ConfirmedOffset() != 9 {
		t.Fatalf("应推进到 9，实际 %d", s.ConfirmedOffset())
	}

	// 歧义的 0-0：本地不超过 1 字节时与之一致，保持本地记录。
	for _, c := range []int64{0, 1} {
		s = newConfirmed(c, nil)
		if err := s.ApplyUpstreamStatus(0, true); err != nil {
			t.Fatalf("本地 %d 字节时 0-0 不应冲突: %v", c, err)
		}
		if s.ConfirmedOffset() != c {
			t.Fatalf("歧义时不得改写本地偏移：%d -> %d", c, s.ConfirmedOffset())
		}
	}

	// 本地已确认超过 1 字节，上游却只报告 0-0：数据丢失，冲突。
	s = newConfirmed(2, nil)
	if err := s.ApplyUpstreamStatus(0, true); !errors.Is(err, ErrProgressConflict) {
		t.Fatalf("本地 2 字节而上游至多 1 字节应报冲突，实际 %v", err)
	}

	// 存在暂存尾部：上游必须与本地记录完全一致。
	s = newConfirmed(8, []byte("tail"))
	if err := s.ApplyUpstreamStatus(8, false); err != nil {
		t.Fatalf("上游与本地一致时不应报错: %v", err)
	}
	if s.ClientOffset() != 12 {
		t.Fatalf("公布进度应包含暂存尾部，实际 %d", s.ClientOffset())
	}
	if err := s.ApplyUpstreamStatus(9, false); !errors.Is(err, ErrProgressConflict) {
		t.Fatalf("存在暂存尾部时上游超前应报冲突，实际 %v", err)
	}
	if err := s.ApplyUpstreamStatus(4, false); !errors.Is(err, ErrProgressConflict) {
		t.Fatalf("存在暂存尾部时上游回退应报冲突，实际 %v", err)
	}
}

// TestManagerReserveHoldsSlot（复审二 问题 10）：预留的会话占用名额且不会被淘汰或回收，
// 在调用方解除预留之前，其他请求无法获取它；解除后恢复为普通会话。
func TestManagerReserveHoldsSlot(t *testing.T) {
	base := time.Now()
	m := NewManager(1, time.Minute)
	defer m.Close()
	m.now = func() time.Time { return base }

	// 容量已满且唯一会话空闲：预留新会话会淘汰空闲会话。
	idle := NewSession("idle", "repo", "subj")
	if err := m.Create(idle); err != nil {
		t.Fatal(err)
	}
	reserved := NewSession("reserved", "repo", "subj")
	if err := m.Reserve(reserved); err != nil {
		t.Fatalf("应能淘汰空闲会话完成预留: %v", err)
	}
	if _, ok := m.Lookup("idle"); ok {
		t.Fatal("空闲会话应被淘汰")
	}

	// 预留期间：容量淘汰与 TTL 回收都不得移除它；再次预留必须被拒绝。
	if err := m.Reserve(NewSession("other", "repo", "subj")); err == nil {
		t.Fatal("名额已被预留占用时应拒绝再次预留")
	}
	m.now = func() time.Time { return base.Add(2 * time.Minute) }
	m.expireIdle()
	if _, ok := m.Lookup("reserved"); !ok {
		t.Fatal("预留中的会话不得被空闲回收")
	}

	// 解除预留后成为普通会话，可被后续请求获取。
	m.now = func() time.Time { return base }
	m.Unreserve(reserved)
	got, err := m.Acquire("reserved")
	if err != nil {
		t.Fatalf("解除预留后应可获取: %v", err)
	}
	m.Release(got, false)

	// 预留失败不改变现状：容量满且全部被占用时拒绝。
	busy, err := m.Acquire("reserved")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Reserve(NewSession("third", "repo", "subj")); err == nil {
		t.Fatal("容量满且全部被占用时应拒绝预留")
	}
	if m.Len() != 1 {
		t.Fatalf("被拒绝的预留不得改变会话数，实际 %d", m.Len())
	}
	m.Release(busy, false)
}
