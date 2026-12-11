package firewall

import (
	"sync"
	"time"
)

// Conn 是转发路径上的一条连接。数据面只需要目的协议与端口来选规则，
// ID 用于把结果与观测记录对齐。
type Conn struct {
	ID    int
	Proto string
	Port  int
}

// RouteResult 是一条连接经过转发路径后的结论。
type RouteResult struct {
	ConnID int
	// Drop 为 true 时连接被丢弃，Container 为空。
	Drop bool
	// Default 为 true 表示没有显式规则命中，走的是默认策略/兜底容器。
	Default bool
	// RuleID 是命中规则的编号；默认路由时为 0。
	RuleID int
	// Container 是实际选中的目标容器。
	Container string
	// Hops 是到目标容器的跳数。索引裁决一次完成，固定为 1；
	// 丢弃连接为 0。事故前走错容器后还要经错误容器中继，平均多一跳。
	Hops int
	// MatchNS 是本次 Table.Match 的耗时（纳秒）。
	MatchNS int64
}

// Forwarder 把 Table 的匹配结论接到容器转发目标上。
//
// defaultContainer 是“未命中且默认放行”时的兜底容器；
// 表的默认策略为丢弃时，未命中连接直接 Drop，不产生转发。
type Forwarder struct {
	table            *Table
	defaultContainer string
}

// NewForwarder 构造转发器。
func NewForwarder(t *Table, defaultContainer string) *Forwarder {
	return &Forwarder{table: t, defaultContainer: defaultContainer}
}

// Table 返回底层规则表。
func (f *Forwarder) Table() *Table { return f.table }

// Forward 处理一条连接：计时匹配并产出容器路由结论。
func (f *Forwarder) Forward(c Conn) RouteResult {
	start := time.Now()
	d := f.table.Match(c.Port, c.Proto)
	matchNS := time.Since(start).Nanoseconds()

	r := RouteResult{ConnID: c.ID, RuleID: d.RuleID, MatchNS: matchNS}
	switch d.Action {
	case Forward:
		r.Container = d.Container
		r.Hops = 1
	case DropAction:
		r.Drop = true
		// 默认丢弃产生的 Drop 没有 RuleID；显式丢弃规则带 RuleID。
		if d.RuleID == 0 {
			r.Default = true
		}
	case NoMatch:
		if f.table.DefaultDrop() {
			r.Drop = true
			r.Default = true
		} else {
			r.Container = f.defaultContainer
			r.Default = true
			r.Hops = 1
		}
	}
	return r
}

// ReplaySequential 按顺序处理全部连接，返回与 conns 等长、下标对齐的结果。
func ReplaySequential(f *Forwarder, conns []Conn) []RouteResult {
	out := make([]RouteResult, len(conns))
	for i, c := range conns {
		out[i] = f.Forward(c)
	}
	return out
}

// ReplayConcurrent 用 workers 个 goroutine 并发处理连接。
// 每个结果只写入自己的下标，不存在数据竞争；规则命中计数由 Table
// 内的原子计数器维护，并发观测到的计数与实际处理次数严格一致。
func ReplayConcurrent(f *Forwarder, conns []Conn, workers int) []RouteResult {
	if workers < 1 {
		workers = 1
	}
	out := make([]RouteResult, len(conns))
	if workers > len(conns) {
		workers = len(conns)
	}

	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				out[i] = f.Forward(conns[i])
			}
		}()
	}
	for i := range conns {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return out
}

// ExpectedRoute 是规则语义的独立参考结论。
type ExpectedRoute struct {
	Drop      bool
	Default   bool
	RuleID    int
	Container string
}

// effectiveRuleID 与 Compile 的编号规则保持一致：ID 为 0 时按位置补号。
func effectiveRuleID(r Rule, index int) int {
	if r.ID != 0 {
		return r.ID
	}
	return index + 1
}

// OracleRoute 是验收对账用的朴素参考实现：直接按表序线性首匹配，
// 不经过 Table 索引和原子计数，用来独立判定每条连接“本该去哪个容器”。
func OracleRoute(rs []Rule, def bool, defaultContainer string, c Conn) ExpectedRoute {
	p := NormalizeProto(c.Proto)
	for i, r := range rs {
		if NormalizeProto(r.Proto) == p && r.Port == c.Port {
			id := effectiveRuleID(r, i)
			if r.Drop {
				return ExpectedRoute{Drop: true, RuleID: id}
			}
			return ExpectedRoute{Container: r.Container, RuleID: id}
		}
	}
	if def {
		return ExpectedRoute{Drop: true, Default: true}
	}
	return ExpectedRoute{Container: defaultContainer, Default: true}
}

// CompareRoutes 把实际结果与参考实现逐条对账，返回不一致连接的 ID 列表。
func CompareRoutes(rs []Rule, def bool, defaultContainer string, conns []Conn, got []RouteResult) []int {
	var bad []int
	for i, c := range conns {
		exp := OracleRoute(rs, def, defaultContainer, c)
		g := got[i]
		if g.Drop != exp.Drop ||
			g.Container != exp.Container ||
			g.RuleID != exp.RuleID ||
			g.Default != exp.Default {
			bad = append(bad, c.ID)
		}
	}
	return bad
}

// ExpectedCounts 按参考语义统计每条规则（按下标对齐 rs）的命中数与未命中数。
func ExpectedCounts(rs []Rule, def bool, defaultContainer string, conns []Conn) (hits []int64, miss int64) {
	hits = make([]int64, len(rs))
	idPos := make(map[int]int, len(rs))
	for i, r := range rs {
		idPos[effectiveRuleID(r, i)] = i
	}
	for _, c := range conns {
		e := OracleRoute(rs, def, defaultContainer, c)
		if e.RuleID != 0 {
			hits[idPos[e.RuleID]]++
		} else {
			miss++
		}
	}
	return hits, miss
}
