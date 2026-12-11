package userns

import (
	"fmt"
	"sync"
	"unsafe"
)

// Allocator 是跨容器共享的宿主侧 UID 池分配器。
//
// 每个并发启动的容器调用 AllocateRoot 领取一段宿主连续 UID，Allocator 用
// 互斥锁保护一个单调游标做 bump 分配：授予的宿主段按领取顺序首尾相接，
// 因此【构造上】两两不重叠（不存在“检查后再分配”的竞态窗口）。容器各自
// 的 uid_map 内侧都从 inside 0 开始，那是不同命名空间内的 ID，互不影响；
// Allocator 只对共享的宿主侧空间负责。
//
// Allocator 并发安全；Snapshot 返回某一时刻全部已授予段的一致副本，
// 观测方拿到的映射表永远是完整、无撕裂的。分配热路径除追加切片外无分配，
// 长度为 1 的最小段与 65536 的大段走同一条 O(1) 路径，边界上不退化。
type Allocator struct {
	mu      sync.Mutex
	base    int64 // 池起点（含），必须 >=1，保证 root 映射不落宿主 root
	poolEnd int64 // 池排他右端：base + poolSize
	cursor  int64 // 下一段的起始宿主 UID
	grants  []Map // 已授予的 root 映射（Outside 段按分配顺序追加）
}

// NewAllocator 创建宿主 UID 池。base 是池起点，poolSize 是 UID 个数。
// 安全约束：base >= 1（否则首个 inside=0 的 root 段会映射到宿主 uid 0），
// 且 [base, base+poolSize) 必须落在 uid_t 空间内。
func NewAllocator(base, poolSize int) (*Allocator, error) {
	if base < 1 {
		return nil, fmt.Errorf("%w: 池起点 base=%d 必须 >=1，避免容器 root 落到宿主 root", ErrBadMap, base)
	}
	if poolSize <= 0 {
		return nil, fmt.Errorf("%w: 池容量 poolSize=%d 必须为正", ErrBadMap, poolSize)
	}
	b := int64(base)
	n := int64(poolSize)
	if b > UIDSpace-n { // b+n > UIDSpace
		return nil, fmt.Errorf("%w: 池 [%d,%d) 超出 uid_t 空间", ErrBadMap, base, b+n)
	}
	return &Allocator{
		base:    b,
		poolEnd: b + n,
		cursor:  b,
		grants:  make([]Map, 0, 64),
	}, nil
}

// NewDefaultAllocator 使用 DefaultOutsideBase/DefaultPoolSize 的标准池。
// 该构造不会失败（常量满足全部约束）。
func NewDefaultAllocator() *Allocator {
	a, err := NewAllocator(DefaultOutsideBase, DefaultPoolSize)
	if err != nil {
		panic(fmt.Sprintf("userns: 默认分配器配置非法: %v", err))
	}
	return a
}

// AllocateRoot 为一个新容器分配 root 映射：返回 {Inside:0, Outside:<游标>,
// Length:length}，并把游标推进 length。length 必须为正且池内有足够连续空间。
// 并发调用安全；成功返回的 Map 必然通过 Secure（Outside >= base >= 1）。
func (a *Allocator) AllocateRoot(length int) (Map, error) {
	if length <= 0 {
		return Map{}, fmt.Errorf("%w: root 映射长度 length=%d 必须为正", ErrBadMap, length)
	}
	l := int64(length)

	a.mu.Lock()
	defer a.mu.Unlock()

	start := a.cursor
	end := start + l
	if end > a.poolEnd || end > UIDSpace {
		return Map{}, fmt.Errorf("%w: 需要宿主段 [%d,%d)，池右端 %d（已分配 %d 段）",
			ErrPoolExhausted, start, end, a.poolEnd, len(a.grants))
	}

	m := Map{Inside: 0, Outside: int(start), Length: length}
	// 防御性自检：bump 分配 + base>=1 已保证安全，这里把不变量钉死。
	if !Secure(m) {
		return Map{}, fmt.Errorf("%w: 分配结果 %s 未通过安全校验", ErrRootCoincidence, m.String())
	}
	a.cursor = end
	a.grants = append(a.grants, m)
	return m, nil
}

// AllocateExtent 分配一段任意 Inside 起点的映射（用于非 root 的附加段）。
// 宿主侧仍走同一互斥 bump 游标，保证与 AllocateRoot 的宿主段互不重叠。
func (a *Allocator) AllocateExtent(inside, length int) (Map, error) {
	if inside < 0 || length <= 0 {
		return Map{}, fmt.Errorf("%w: inside=%d length=%d 非法", ErrBadMap, inside, length)
	}
	l := int64(length)

	a.mu.Lock()
	defer a.mu.Unlock()

	start := a.cursor
	end := start + l
	if end > a.poolEnd || end > UIDSpace {
		return Map{}, fmt.Errorf("%w: 需要宿主段 [%d,%d)", ErrPoolExhausted, start, end)
	}
	m := Map{Inside: inside, Outside: int(start), Length: length}
	if !Valid(m) {
		return Map{}, fmt.Errorf("%w: 分配结果 %s 结构非法", ErrBadMap, m.String())
	}
	a.cursor = end
	a.grants = append(a.grants, m)
	return m, nil
}

// Snapshot 返回当前全部已授予映射的一致副本。调用方拿到切片后可自由读取，
// 不受后续并发分配影响——这是“并发启动观测到的映射一致”的观测入口。
func (a *Allocator) Snapshot() []Map {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Map, len(a.grants))
	copy(out, a.grants)
	return out
}

// Count 返回已授予段数。
func (a *Allocator) Count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.grants)
}

// Remaining 返回池中尚未分配的宿主 UID 个数。
func (a *Allocator) Remaining() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.poolEnd - a.cursor
}

// CheckOutside 校验全部已授予段在【宿主侧】两两不重叠且都结构合法。
// 注意不能直接对 grants 调 Validate：各段 Inside 都为 0 分属不同容器的
// 命名空间，内侧同号是正常的；分配器只负责共享宿主空间的无重叠。
func (a *Allocator) CheckOutside() error {
	a.mu.Lock()
	grants := make([]Map, len(a.grants))
	copy(grants, a.grants)
	poolEnd := a.poolEnd
	a.mu.Unlock()

	for i, m := range grants {
		if !Valid(m) {
			return fmt.Errorf("%w: 已授予段 %d %s", ErrBadMap, i, m.String())
		}
		if int64(m.Outside)+int64(m.Length) > poolEnd {
			return fmt.Errorf("%w: 已授予段 %s 越出池右端 %d", ErrOverlap, m.String(), poolEnd)
		}
		for j := i + 1; j < len(grants); j++ {
			if OutsideOverlaps(m, grants[j]) {
				return fmt.Errorf("%w: 分配段 %s 与 %s 宿主侧相交",
					ErrOverlap, m.String(), grants[j].String())
			}
		}
	}
	return nil
}

// RetainedSize 按 Allocator 可达结构保守估算常驻字节数
// （Map 在 amd64 上为 24 字节），用于 8MB 常驻内存的确定性断言，
// 不受 GC 噪声与运行时基线影响。
func (a *Allocator) RetainedSize() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	mapSize := int64(unsafe.Sizeof(Map{}))
	// 切片后备数组按容量计；再加 Allocator 结构体与互斥锁的保守固定开销。
	return int64(cap(a.grants))*mapSize + int64(unsafe.Sizeof(Allocator{})) + 256
}
