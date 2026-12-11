// Package memlock 做敏感内存锁定与换出检查。
//
// 密钥等敏感数据不能留在可被换出的匿名页里：一旦系统内存紧张，这些页
// 会被写入交换分区，事后可以被离线捞取。本包提供：
//
//	Pool   在锁定额度（字节）内分配区域，超额返回 ErrLimit；
//	Buffer 一段页对齐的匿名内存，创建时即 mlock 并标记 MADV_DONTDUMP；
//	Snapshot / Region 供并发场景下观测锁定状态与换出状态。
//
// 为了把单次加锁的开销压到验收线以内，Pool 会保留一批已经清零但保持
// 锁定的空闲区域供下次分配直接复用；复用路径不进入内核锁定调用。
package memlock

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
)

var (
	// ErrSize 表示请求的字节数非法（<=0 或过大）。
	ErrSize = errors.New("memlock: invalid region size")
	// ErrLimit 表示锁定额度不足，调用方应降级而不是继续持有明文。
	ErrLimit = errors.New("memlock: lock budget exhausted")
	// ErrUnsupported 表示当前平台不支持内存锁定。
	ErrUnsupported = errors.New("memlock: platform does not support memory locking")
	// ErrClosedBuffer 表示区域已关闭。
	ErrClosedBuffer = errors.New("memlock: buffer closed")
)

// Region 是一段内存。
type Region struct {
	Bytes   int
	Locked  bool
	Swapped bool
}

// Unsafe 判断是否存在泄漏风险：敏感且已换出。
func Unsafe(r Region) bool { return r.Swapped && !r.Locked }

// Lockable 判断锁定额度是否够。
//
// 边界语义：limit<=0、need<=0 或 used 非法一律不可锁；判断用减法而不
// 是 used+need，避免大数值相加溢出后误判为“额度够”。
func Lockable(used, limit, need int) bool {
	if limit <= 0 || need <= 0 || used < 0 || used > limit {
		return false
	}
	return need <= limit-used
}

// Stats 是一次锁定状态快照。
type Stats struct {
	Limit   int // 额度上限（字节）
	Used    int // 已交给调用方、仍锁定的字节数
	Spare   int // 保留待复用、仍锁定的空闲字节数
	Regions int // 当前持有的区域数
}

// Locked 返回当前由本池锁定的总字节数，即 Used+Spare。
func (s Stats) Locked() int { return s.Used + s.Spare }

// Snapshot 是一致性观测结果：Regions 与 Stats 在同一临界区内取得，
// 因此 len(Regions)==Stats.Regions，且快照中的区域全部处于锁定状态。
type Snapshot struct {
	Stats   Stats
	Regions []Region
}

// Pool 在固定额度内分配锁定区域。零值不可用，请用 NewPool 或 DefaultPool。
//
// 并发安全：所有记账都在 mu 下完成，额度在任何系统调用之前预占，因此
// 并发分配不会超卖；失败不会改变已持有区域的锁定状态。
type Pool struct {
	mu         sync.Mutex
	limit      int
	used       int
	regions    map[*Buffer]struct{}
	spare      map[int][][]byte // 按页对齐后的尺寸分桶，内容已清零
	spareBytes int
}

var (
	defaultOnce sync.Once
	defaultPool *Pool
)

// defaultCap 限制默认池的额度，避免密钥材料无节制占用进程的 mlock 配额。
// 验收要求常驻的敏感内存不超过 32MiB，这里取同一上限。
const defaultCap = 32 << 20 // 32 MiB

// DefaultLimit 返回默认池的额度：进程 RLIMIT_MEMLOCK 软上限，且不超过
// 32 MiB；取不到或无限时退回 defaultCap。
func DefaultLimit() int {
	n, err := memlockRlimit()
	if err != nil || n <= 0 || n > defaultCap {
		return defaultCap
	}
	return n
}

// DefaultPool 返回进程级默认池，首次调用时按 DefaultLimit 创建。
func DefaultPool() *Pool {
	defaultOnce.Do(func() { defaultPool = NewPool(DefaultLimit()) })
	return defaultPool
}

// Lock 使用默认池锁定 n 字节（页对齐）内存。
func Lock(n int) (*Buffer, error) { return DefaultPool().Lock(n) }

// DefaultStats 返回默认池的当前统计。
func DefaultStats() Stats { return DefaultPool().Stats() }

// NewPool 创建额度为 limit 字节的池。limit<=0 表示不允许任何锁定分配
// （与 Lockable 的边界语义一致）。
func NewPool(limit int) *Pool {
	p := &Pool{
		limit:   limit,
		regions: make(map[*Buffer]struct{}),
		spare:   make(map[int][][]byte),
	}
	if limit < 0 {
		p.limit = 0
	}
	return p
}

// Limit 返回池的额度。
func (p *Pool) Limit() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.limit
}

// Lock 在额度内分配并锁定 n 字节，返回页对齐的区域。
//
// 若池中保留着同尺寸的空闲区域，直接复用（不调用 mlock/mmap）；否则
// 先预占额度，必要时淘汰保留区域腾出额度，再新建并锁定映射。
func (p *Pool) Lock(n int) (*Buffer, error) {
	if p == nil {
		return nil, ErrLimit
	}
	if n <= 0 || n > maxRegionSize() {
		return nil, ErrSize
	}
	size := roundPage(n)

	p.mu.Lock()
	// 快路径：复用同尺寸的已锁定空闲区域，完全不走系统调用。
	if list := p.spare[size]; len(list) > 0 {
		data := list[len(list)-1]
		p.spare[size] = list[:len(list)-1]
		p.spareBytes -= size
		p.used += size
		b := &Buffer{pool: p, data: data, size: size}
		b.locked.Store(true)
		p.regions[b] = struct{}{}
		p.mu.Unlock()
		return b, nil
	}
	if !Lockable(p.used+p.spareBytes, p.limit, size) {
		p.mu.Unlock()
		return nil, ErrLimit
	}
	p.used += size

	// 额度已被保留区域占用时，先挑出可淘汰的条目，锁外释放它们。
	var evicted [][]byte
	for p.spareBytes > 0 && p.used+p.spareBytes > p.limit {
		data, ok := p.takeSpareLocked()
		if !ok {
			break
		}
		evicted = append(evicted, data)
	}
	p.mu.Unlock()

	for _, data := range evicted {
		_ = unlockRegion(data)
		_ = unmapRegion(data)
	}

	b, err := newBuffer(size)
	if err != nil {
		p.release(size, nil)
		return nil, err
	}
	b.pool = p
	b.size = size

	p.mu.Lock()
	p.regions[b] = struct{}{}
	p.mu.Unlock()
	b.locked.Store(true)
	return b, nil
}

// takeSpareLocked 取出任意一个保留区域，调用方必须持有 p.mu。
func (p *Pool) takeSpareLocked() ([]byte, bool) {
	for size, list := range p.spare {
		if len(list) == 0 {
			continue
		}
		data := list[len(list)-1]
		if len(list) == 1 {
			delete(p.spare, size)
		} else {
			p.spare[size] = list[:len(list)-1]
		}
		p.spareBytes -= size
		return data, true
	}
	return nil, false
}

// Stats 返回当前额度使用情况。
func (p *Pool) Stats() Stats {
	if p == nil {
		return Stats{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return Stats{Limit: p.limit, Used: p.used, Spare: p.spareBytes, Regions: len(p.regions)}
}

// Snapshot 在同一临界区内取得统计与每个区域的锁定状态，供并发观测。
func (p *Pool) Snapshot() Snapshot {
	if p == nil {
		return Snapshot{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s := Snapshot{
		Stats:   Stats{Limit: p.limit, Used: p.used, Spare: p.spareBytes, Regions: len(p.regions)},
		Regions: make([]Region, 0, len(p.regions)),
	}
	for b := range p.regions {
		s.Regions = append(s.Regions, Region{Bytes: b.size, Locked: b.locked.Load() && !b.closed.Load()})
	}
	return s
}

// Prewarm 预先锁定 count 个 size 字节的空闲区域，让之后的 Lock(size)
// 走无系统调用的复用路径。预热的区域同样计入额度与常驻内存。
func (p *Pool) Prewarm(size, count int) error {
	if p == nil {
		return ErrLimit
	}
	if size <= 0 || count <= 0 || size > maxRegionSize() {
		return ErrSize
	}
	sz := roundPage(size)
	bufs := make([]*Buffer, 0, count)
	for i := 0; i < count; i++ {
		b, err := p.Lock(sz)
		if err != nil {
			for _, x := range bufs {
				x.Close()
			}
			return err
		}
		bufs = append(bufs, b)
	}
	for _, b := range bufs {
		_ = b.Close() // Close 会清零并保留为锁定空闲区域
	}
	return nil
}

// Drop 释放所有保留的空闲区域，把额度与 VmLck 归还内核。已交给调用方
// 的区域不受影响。
func (p *Pool) Drop() {
	if p == nil {
		return
	}
	p.mu.Lock()
	var all [][]byte
	for _, list := range p.spare {
		all = append(all, list...)
	}
	p.spare = make(map[int][][]byte)
	p.spareBytes = 0
	p.mu.Unlock()
	for _, data := range all {
		_ = unlockRegion(data)
		_ = unmapRegion(data)
	}
}

// release 归还未完成的分配（b==nil）或已关闭的区域。
func (p *Pool) release(size int, b *Buffer) {
	p.mu.Lock()
	if p.used >= size {
		p.used -= size
	}
	if p.used < 0 {
		p.used = 0
	}
	if b != nil {
		delete(p.regions, b)
	}
	p.mu.Unlock()
}

// Buffer 是一段已锁定、不会被换出且不进入核心转储的内存。
// 使用完毕后必须调用 Close；Close 幂等。
type Buffer struct {
	pool   *Pool
	data   []byte
	size   int
	closed atomic.Bool
	locked atomic.Bool
}

// newBuffer 分配页对齐匿名内存、锁定并标记不转储。
func newBuffer(size int) (*Buffer, error) {
	data, err := mmapRegion(size)
	if err != nil {
		return nil, err
	}
	if err := lockRegion(data); err != nil {
		// 锁定失败时 mlock 不保证没有部分成功，尽力回滚。
		_ = unlockRegion(data)
		_ = unmapRegion(data)
		return nil, err
	}
	dontDump(data) // 尽力而为：失败也不改变“已锁定”这一事实
	return &Buffer{data: data, size: size}, nil
}

// Bytes 返回底层存储。调用方不得在 Close 之后使用，也不得把内容拷贝
// 到未锁定的堆内存中长期保存。
func (b *Buffer) Bytes() []byte {
	if b == nil || b.closed.Load() {
		return nil
	}
	return b.data
}

// Len 返回区域字节数（页对齐）。
func (b *Buffer) Len() int {
	if b == nil {
		return 0
	}
	return b.size
}

// Locked 报告区域当前是否处于锁定状态。
func (b *Buffer) Locked() bool {
	if b == nil {
		return false
	}
	return b.locked.Load() && !b.closed.Load()
}

// Region 返回本区域的观测结果；Swapped 通过 /proc/self/pagemap 实时读取，
// 若平台不支持则返回 false 与错误。
func (b *Buffer) Region() (Region, error) {
	if b == nil || b.closed.Load() {
		return Region{}, ErrClosedBuffer
	}
	sw, err := swapped(b.data)
	if err != nil {
		return Region{Bytes: b.size, Locked: b.locked.Load()}, err
	}
	return Region{Bytes: b.size, Locked: b.locked.Load(), Swapped: sw}, nil
}

// Wipe 原地清零区域内容。区域仍保持锁定，可用于密钥轮换。
func (b *Buffer) Wipe() {
	if b == nil || b.closed.Load() {
		return
	}
	zero(b.data)
}

// Close 先清零、再决定保留或解锁释放，最后归还额度。重复调用无害。
func (b *Buffer) Close() error {
	if b == nil {
		return nil
	}
	if !b.closed.CompareAndSwap(false, true) {
		return nil
	}
	// 清零必须发生在解锁之前：解锁后的页可能被内核换出。
	zero(b.data)

	p := b.pool
	size := b.size
	p.mu.Lock()
	if p.used >= size {
		p.used -= size
	}
	delete(p.regions, b)
	// 保留为空闲锁定区域，前提是仍在额度之内。按字节额度约束就够了：
	// 单个区域至少一页，因此在 defaultCap 之下保留条目数天然有界。
	keep := p.limit > 0 && p.used+size+p.spareBytes <= p.limit
	if keep {
		p.spare[size] = append(p.spare[size], b.data)
		p.spareBytes += size
	}
	p.mu.Unlock()

	b.locked.Store(false)
	data := b.data
	b.data = nil
	if keep {
		// 保持映射与 mlock 状态；下次 Lock 直接复用。
		return nil
	}
	err := unlockRegion(data)
	if uerr := unmapRegion(data); err == nil {
		err = uerr
	}
	return err
}

var zeroPad [4096]byte

// zero 清零切片，并阻止编译器把写操作优化掉。
func zero(b []byte) {
	for len(b) > 0 {
		n := copy(b, zeroPad[:])
		b = b[n:]
	}
	runtime.KeepAlive(b)
}
