// 进程内的布局观测发布/读取存储：布局一旦发布即为不可变快照，
// 并发读者拿到的永远是完整、一致的同一份布局（“读到的一致”）。
package aslr

import "sync"

// Snapshot 是一次已发布的布局观测快照。
type Snapshot struct {
	Seq               uint64 `json:"seq"`
	Layout            Layout `json:"layout"`
	PublishedUnixNano int64  `json:"published_unix_nano"`
}

// Store 是并发安全的布局观测仓库：写者 Publish 发布不可变快照，
// 读者 Latest/Get 读取；内部用 RWMutex 保护，布局在发布时深拷贝。
type Store struct {
	mu      sync.RWMutex
	nextSeq uint64
	latest  *Snapshot
	bySeq   map[uint64]Snapshot
}

// NewStore 创建空仓库。
func NewStore() *Store {
	return &Store{bySeq: map[uint64]Snapshot{}}
}

// Publish 深拷贝布局并发布为新快照，返回发布后的快照副本。
func (s *Store) Publish(l Layout, publishedUnixNano int64) Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextSeq++
	snap := Snapshot{
		Seq:               s.nextSeq,
		Layout:            *l.Clone(),
		PublishedUnixNano: publishedUnixNano,
	}
	// 发布后布局视为不可变；map 与 latest 指向同一份快照值，
	// 读取方只做只读访问，因此并发读无需再拷贝。
	s.bySeq[snap.Seq] = snap
	latest := snap
	s.latest = &latest
	return snap
}

// Latest 返回最新快照；尚未发布时 ok=false。
func (s *Store) Latest() (Snapshot, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.latest == nil {
		return Snapshot{}, false
	}
	return *s.latest, true
}

// Get 按序号读取快照。
func (s *Store) Get(seq uint64) (Snapshot, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap, ok := s.bySeq[seq]
	return snap, ok
}

// Len 返回已发布快照数。
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.bySeq)
}
