// Package quarantine 做隔离与恢复判定。
//
// 本文件在既有纯谓词 ShouldHold/Releasable 之上提供并发安全的隔离区台账
// Zone：批量入库时按 ShouldHold 立即分流，命中“静默异常且原因为空”的对象
// 永远停留在 StatusHeld，任何批准都不能把它们放回生产。
package quarantine

import (
	"errors"
	"sync"
)

// Status 是台账中一个对象的生命周期状态。
type Status int

const (
	// StatusPending 已入库，规则上可恢复，等待批准放行。
	StatusPending Status = 0
	// StatusHeld 保持隔离：静默异常且未写原因，或被规则暂扣。
	StatusHeld Status = 1
	// StatusReleased 已批准并放回生产（终态，不可回退）。
	StatusReleased Status = 2
)

// String 返回状态的可读名称，用于验收日志与报告。
func (s Status) String() string {
	switch s {
	case StatusPending:
		return "PENDING"
	case StatusHeld:
		return "HELD"
	case StatusReleased:
		return "RELEASED"
	default:
		return "UNKNOWN"
	}
}

// Outcome 是一次放行尝试的结论分类。
type Outcome int

const (
	// OutcomeReleased 本次尝试成功放行。
	OutcomeReleased Outcome = iota
	// OutcomeHoldBlocked 命中静默空原因规则，被隔离闸门拒绝。
	OutcomeHoldBlocked
	// OutcomeNotApproved 规则允许但缺少批准。
	OutcomeNotApproved
	// OutcomeDuplicate 对象已放行，重复尝试被幂等拒绝。
	OutcomeDuplicate
	// OutcomeNotFound 台账中没有该 ID。
	OutcomeNotFound
)

// String 返回结论的可读名称。
func (o Outcome) String() string {
	switch o {
	case OutcomeReleased:
		return "RELEASED"
	case OutcomeHoldBlocked:
		return "HOLD_BLOCKED"
	case OutcomeNotApproved:
		return "NOT_APPROVED"
	case OutcomeDuplicate:
		return "DUPLICATE"
	case OutcomeNotFound:
		return "NOT_FOUND"
	default:
		return "UNKNOWN"
	}
}

// 台账层面的哨兵错误，调用方可用 errors.Is 判定拒绝原因。
var (
	// ErrNotFound 表示 ID 不在隔离台账中。
	ErrNotFound = errors.New("quarantine: 对象不在隔离台账中")
	// ErrHoldBlocked 表示对象命中静默空原因规则，禁止放回生产。
	ErrHoldBlocked = errors.New("quarantine: 静默异常且原因为空，必须保持隔离，禁止放回生产")
	// ErrNotApproved 表示放行缺少人工/策略批准。
	ErrNotApproved = errors.New("quarantine: 放行缺少批准")
	// ErrAlreadyReleased 表示对象已经放行，重复放行被拒绝。
	ErrAlreadyReleased = errors.New("quarantine: 对象已放回生产，重复放行被拒绝")
)

// ReleaseResult 记录一次放行尝试的结果。
type ReleaseResult struct {
	ID      int
	Outcome Outcome
	Status  Status
}

// Stats 是台账在某一时刻的一致计数快照（由 Zone.Stats 在同一把读锁内拷贝）。
type Stats struct {
	Total       int // 入库对象总数
	Held        int // 处于隔离状态的对象数（静默空原因，只增不减）
	Pending     int // 等待批准放行的对象数
	Released    int // 已放行对象数
	HoldBlocked int // 对必须隔离对象的放行尝试被拒次数
	NotApproved int // 因未批准被拒次数
	Duplicate   int // 对已放行对象的重复尝试次数
	NotFound    int // 未知 ID 尝试次数
}

// View 是对象状态的只读快照条目，Snapshot 返回的副本可自由持有。
type View struct {
	ID     int
	Silent bool
	Reason string
	Status Status
}

// record 是台账内部记录；status 全部在 Zone.mu 保护下访问。
type record struct {
	item   Item
	status Status
}

// Zone 是并发安全的隔离区台账。
//
// 所有状态迁移都在同一把互斥锁内完成，因此并发放行与并发观测不会看到
// 撕裂的中间状态；判定规则每次放行时从不可变的 Item 重新计算，不依赖
// 入库时的缓存结论。零值不可用，请用 NewZone 构造。
type Zone struct {
	mu      sync.RWMutex
	records map[int]*record
	order   []int
	stats   Stats
}

// NewZone 创建一个空的隔离区台账。
func NewZone() *Zone {
	return &Zone{records: make(map[int]*record)}
}

// IngestReport 是批量入库的分流结果。
type IngestReport struct {
	Ingested  int // 实际登记数
	Held      int // 入库即判定隔离数
	Pending   int // 入库后待批准数
	Duplicate int // 因 ID 已存在而跳过的数量
}

// Ingest 批量登记对象，并立即按 ShouldHold 分流：
// 静默且原因为空 → StatusHeld；其余 → StatusPending。
// 重复 ID 以首次登记为准，计入 Duplicate，不覆盖既有状态。
func (z *Zone) Ingest(items []Item) IngestReport {
	z.mu.Lock()
	defer z.mu.Unlock()

	var rep IngestReport
	for _, it := range items {
		if _, exists := z.records[it.ID]; exists {
			rep.Duplicate++
			continue
		}
		r := &record{item: it}
		if ShouldHold(it) {
			r.status = StatusHeld
			z.stats.Held++
			rep.Held++
		} else {
			r.status = StatusPending
			z.stats.Pending++
			rep.Pending++
		}
		z.records[it.ID] = r
		z.order = append(z.order, it.ID)
		z.stats.Total++
		rep.Ingested++
	}
	return rep
}

// Release 尝试把 id 放回生产。
//
// 安全闸门顺序：
//  1. ID 必须存在；
//  2. 重新执行 ShouldHold：命中“静默异常且原因为空”一律拒绝
//     （ErrHoldBlocked），approved 不能覆盖该规则，状态保持 Held；
//  3. 已放行则幂等拒绝（ErrAlreadyReleased）；
//  4. 未批准拒绝（ErrNotApproved）；
//  5. 以上均通过才迁移到 StatusReleased。
//
// 该方法并发安全；同一 ID 的并发放行只有一次能成功。
func (z *Zone) Release(id int, approved bool) (ReleaseResult, error) {
	z.mu.Lock()
	defer z.mu.Unlock()

	r, ok := z.records[id]
	if !ok {
		z.stats.NotFound++
		return ReleaseResult{ID: id, Outcome: OutcomeNotFound}, ErrNotFound
	}

	// 规则是唯一闸门：每次放行都按当前 Item 重新判定。
	if ShouldHold(r.item) {
		r.status = StatusHeld // 防御性收敛：隔离对象永远停在 Held
		z.stats.HoldBlocked++
		return ReleaseResult{ID: id, Outcome: OutcomeHoldBlocked, Status: StatusHeld}, ErrHoldBlocked
	}

	if r.status == StatusReleased {
		z.stats.Duplicate++
		return ReleaseResult{ID: id, Outcome: OutcomeDuplicate, Status: StatusReleased}, ErrAlreadyReleased
	}

	if !approved {
		z.stats.NotApproved++
		return ReleaseResult{ID: id, Outcome: OutcomeNotApproved, Status: r.status}, ErrNotApproved
	}

	r.status = StatusReleased
	z.stats.Pending--
	z.stats.Released++
	return ReleaseResult{ID: id, Outcome: OutcomeReleased, Status: StatusReleased}, nil
}

// Status 返回单个对象的当前状态；ID 不存在时 ok=false。
func (z *Zone) Status(id int) (Status, bool) {
	z.mu.RLock()
	defer z.mu.RUnlock()
	r, ok := z.records[id]
	if !ok {
		return StatusPending, false
	}
	return r.status, true
}

// Snapshot 返回按入库顺序排列的一致状态副本。
// 整个拷贝在同一把读锁内完成，快照内各条目属于同一个瞬间，
// 不会出现跨记录的状态撕裂。
func (z *Zone) Snapshot() []View {
	z.mu.RLock()
	defer z.mu.RUnlock()

	views := make([]View, 0, len(z.order))
	for _, id := range z.order {
		r := z.records[id]
		views = append(views, View{
			ID:     r.item.ID,
			Silent: r.item.Silent,
			Reason: r.item.Reason,
			Status: r.status,
		})
	}
	return views
}

// Stats 返回台账计数的一致快照。
func (z *Zone) Stats() Stats {
	z.mu.RLock()
	defer z.mu.RUnlock()
	return z.stats
}

// Evaluate 对一批对象做无状态判定汇总，不触碰台账、不修改输入。
// 它是判定热路径的批量入口：逐条调用与 ShouldHold 完全相同的规则。
func Evaluate(items []Item) BatchVerdict {
	v := BatchVerdict{Total: len(items), HoldIDs: make([]int, 0)}
	for _, it := range items {
		if ShouldHold(it) {
			v.Hold++
			v.HoldIDs = append(v.HoldIDs, it.ID)
		} else {
			v.Eligible++
		}
	}
	return v
}

// BatchVerdict 是一批对象的判定汇总。
type BatchVerdict struct {
	Total    int   // 对象总数
	Hold     int   // 应保持隔离数（静默且原因为空）
	Eligible int   // 规则上可恢复数
	HoldIDs  []int // 应隔离对象的 ID（按输入顺序）
}
