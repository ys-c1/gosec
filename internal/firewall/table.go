package firewall

import (
	"fmt"
	"sync/atomic"
)

// counter 是带缓存行填充的原子计数器。每条规则一个计数，
// 填充后相邻规则的计数不在同一缓存行上，并发转发时没有伪共享。
// 300 个计数约占 19KB，相对 16MB 常驻预算可以忽略。
type counter struct {
	n atomic.Int64
	_ [56]byte
}

// Issue 描述一条规则在编译期发现的数据问题。
type Issue struct {
	RuleID int
	Kind   string // shadowed / missing-container
	Detail string
}

// CompileReport 是规则表编译后的生效对账结果。
type CompileReport struct {
	// Total 输入规则总数。
	Total int
	// Effective 作为某个匹配键首条赢家、真正能被命中的规则数。
	Effective int
	// Shadowed 被前面同键规则完全覆盖、永远不会生效的规则数。
	Shadowed int
	// Issues 是遮蔽或目标缺失等问题，编译不静默丢弃，全部列出。
	Issues []Issue
}

// Table 是编译后的不可变规则索引。
//
// 编译完成后 rules 与 index 不再改变，Match 可被任意多个 goroutine
// 并发调用；每条规则的命中数用原子计数维护，SnapshotHits 可随时取
// 与转发路径对账的快照。
type Table struct {
	rules []Rule
	index map[Key]int
	hits  []counter
	miss  atomic.Int64
	// def 是未命中时的默认丢弃策略，与 Decide 的 def 参数同义：
	// true 表示默认丢弃，false 表示默认放行（由 Forwarder 给兜底容器）。
	def bool
	rep CompileReport
}

// Compile 把原始规则表编译成哈希索引。
//
// 语义与 Decide 一致：同一匹配键以表内第一条规则为准（首命中优先），
// 后面的同键规则计入 Shadowed 并写进 Report，而不是在 map 赋值时被
// 悄悄覆盖。端口超出 0..65535 属于硬错误，返回 error，避免带病上线。
func Compile(rs []Rule, def bool) (*Table, CompileReport, error) {
	t := &Table{
		rules: make([]Rule, len(rs)),
		index: make(map[Key]int, len(rs)),
		hits:  make([]counter, len(rs)),
		def:   def,
	}
	copy(t.rules, rs)

	first := make(map[Key]int, len(rs))
	for i := range t.rules {
		r := &t.rules[i]
		if r.ID == 0 {
			r.ID = i + 1
		}
		if r.Port < 0 || r.Port > 65535 {
			return nil, CompileReport{}, fmt.Errorf("规则 #%d 端口非法: %d（允许 0..65535）", r.ID, r.Port)
		}

		k := r.Key()
		if prev, ok := first[k]; ok {
			t.rep.Shadowed++
			t.rep.Issues = append(t.rep.Issues, Issue{
				RuleID: r.ID,
				Kind:   "shadowed",
				Detail: fmt.Sprintf("匹配键 %s/%d 与规则 #%d 相同，首条命中优先，本条被遮蔽", k.Proto, k.Port, t.rules[prev].ID),
			})
			continue
		}
		first[k] = i
		t.index[k] = i
		t.rep.Effective++

		if !r.Drop && r.Container == "" {
			t.rep.Issues = append(t.rep.Issues, Issue{
				RuleID: r.ID,
				Kind:   "missing-container",
				Detail: fmt.Sprintf("规则 #%d 是转发规则但未指定目标容器", r.ID),
			})
		}
	}
	t.rep.Total = len(rs)
	return t, t.rep, nil
}

// DefaultDrop 返回未命中时是否默认丢弃。
func (t *Table) DefaultDrop() bool { return t.def }

// Len 返回规则总数（含被遮蔽的规则）。
func (t *Table) Len() int { return len(t.rules) }

// Effective 返回真正可命中的规则数。
func (t *Table) Effective() int { return t.rep.Effective }

// Report 返回编译报告（只读使用）。
func (t *Table) Report() CompileReport { return t.rep }

// Rules 返回规则表的副本，顺序与输入一致。
func (t *Table) Rules() []Rule {
	out := make([]Rule, len(t.rules))
	copy(out, t.rules)
	return out
}

// Match 对一条连接做单规则匹配并累加命中计数。
// 热路径只有一次 map 查找和一次原子自增，不产生堆分配。
func (t *Table) Match(port int, proto string) Decision {
	k := Key{Proto: NormalizeProto(proto), Port: port}
	if i, ok := t.index[k]; ok {
		t.hits[i].n.Add(1)
		r := t.rules[i]
		if r.Drop {
			return Decision{Action: DropAction, RuleID: r.ID, Rule: r}
		}
		return Decision{Action: Forward, RuleID: r.ID, Container: r.Container, Rule: r}
	}
	t.miss.Add(1)
	if t.def {
		return Decision{Action: DropAction}
	}
	return Decision{Action: NoMatch}
}

// SnapshotHits 返回每条规则（按下标对齐 Rules）的累计命中数快照。
func (t *Table) SnapshotHits() []int64 {
	out := make([]int64, len(t.hits))
	for i := range t.hits {
		out[i] = t.hits[i].n.Load()
	}
	return out
}

// MissCount 返回未命中次数。
func (t *Table) MissCount() int64 { return t.miss.Load() }

// ResetCounters 把所有命中计数清零，用于同一表上跑多轮对账。
func (t *Table) ResetCounters() {
	for i := range t.hits {
		t.hits[i].n.Store(0)
	}
	t.miss.Store(0)
}
