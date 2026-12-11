package entropy

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// 工单 29009 的固定口径。
const (
	// DefaultLowMarkBits 是默认熵池充足阈值（位）。
	// 与骨架 entropy_test.go 中反复使用的 128 位口径一致：
	// 事故现场启动水位只有 32 位，32 < 128，必须判为不足。
	DefaultLowMarkBits = 128

	// DecisionBudget 是验收要求的判定耗时上界：0.01 毫秒 = 10 微秒。
	DecisionBudget = 10 * time.Microsecond

	// MemoryBudgetBytes 是验收要求的常驻内存上界：8 MiB。
	MemoryBudgetBytes = 8 << 20
)

// ErrInvalidLowMark 表示水位阈值非法（非正数）。
var ErrInvalidLowMark = errors.New("entropy: low mark must be positive")

// Pool 是熵池水位的并发安全模型。
//
// 水位是单个原子整数：并发读取只会读到某一次完整的原子加载结果，
// 不存在撕裂值；阈值在构造后不可变。水位单调不减（熵注入只会增加
// 可用估计），首次达到阈值时关闭一次性的 ready 通道，所有阻塞在
// Wait 上的调用方被同时广播唤醒——不轮询、不设 90 秒之类的超时、
// 更不会把低水位误判成充足。
type Pool struct {
	bits atomic.Int64 // 当前水位（位）
	mark int64        // 低水位阈值（位），构造后不变

	mu        sync.Mutex // 保护 reached / reachedAt 与 ready 的关闭
	ready     chan struct{}
	reached   bool
	reachedAt time.Time
}

// NewPool 创建阈值为 lowMark、初始水位为 0 的熵池。
func NewPool(lowMark int) (*Pool, error) {
	if lowMark <= 0 {
		return nil, ErrInvalidLowMark
	}
	return &Pool{
		mark:  int64(lowMark),
		ready: make(chan struct{}),
	}, nil
}

// NewPoolWithBits 创建并预置初始水位的熵池（事故现场：32 位）。
// 若初始水位已不低于阈值，池在构造完成时即为充足状态。
func NewPoolWithBits(initialBits, lowMark int) (*Pool, error) {
	if lowMark <= 0 {
		return nil, ErrInvalidLowMark
	}
	if initialBits < 0 {
		return nil, errors.New("entropy: initial bits must be non-negative")
	}
	p := &Pool{
		mark:  int64(lowMark),
		ready: make(chan struct{}),
	}
	p.bits.Store(int64(initialBits))
	if p.bits.Load() >= p.mark {
		p.mu.Lock()
		p.reached = true
		p.reachedAt = time.Now()
		close(p.ready)
		p.mu.Unlock()
	}
	return p, nil
}

// Mark 返回水位阈值（位），构造后恒定。
func (p *Pool) Mark() int { return int(p.mark) }

// Bits 返回当前观测水位（位）。单次原子加载，可被任意多个 goroutine
// 并发调用，每次返回的都是一个完整、有效的水位值。
func (p *Pool) Bits() int { return int(p.bits.Load()) }

// Snapshot 返回某一时刻的水位状态。LowMark 不可变，因此 State 的两个
// 字段始终属于同一判定口径，可直接交给包级 Sufficient。
func (p *Pool) Snapshot() State {
	return State{Bits: p.Bits(), LowMark: p.Mark()}
}

// Ready 报告当前水位是否充足。它复用包级 Sufficient 的同一条边界
// 语义：Bits == LowMark 即判充足（大于等于，不是严格大于），
// 水位恰好等于阈值时不发生任何退化。
func (p *Pool) Ready() bool {
	return Sufficient(p.Snapshot())
}

// AddBits 向熵池注入 n 位熵并返回注入后的水位。n 必须非负。
// 首次跨越阈值的那次注入会记录越线时刻并关闭 ready 通道，
// 从而唤醒全部等待者；重复注入不会重复关闭通道。
func (p *Pool) AddBits(n int) int {
	if n <= 0 {
		return p.Bits()
	}
	current := p.bits.Add(int64(n))
	p.mu.Lock()
	if !p.reached && current >= p.mark {
		p.reached = true
		p.reachedAt = time.Now()
		close(p.ready)
	}
	p.mu.Unlock()
	return int(current)
}

// ReachedAt 返回水位首次达到阈值的单调时钟时刻。
// 尚未越线时 ok 为 false。
func (p *Pool) ReachedAt() (at time.Time, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reachedAt, p.reached
}

// Wait 阻塞调用方直到水位达到阈值，或 ctx 被取消/超时。
//
// 水位已充足时立即返回 nil；ctx 已结束时返回 ctx.Err()。
// 这正是“水位不足即阻塞”的落点：密钥生成与握手在低水位期间
// 安静等待，而不是带着 32 位熵继续、也不是在 90 秒后批量失败。
func (p *Pool) Wait(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.Ready() {
		return nil
	}
	select {
	case <-p.ready: // 一次性广播：越线即关闭，所有等待者同时就绪
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ReadyChan 返回越线广播通道，供高级编排或测试直接监听。
func (p *Pool) ReadyChan() <-chan struct{} { return p.ready }
