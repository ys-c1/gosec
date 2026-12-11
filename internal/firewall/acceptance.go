package firewall

import (
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"strings"
)

// Check 是一条验收项及其证据。
type Check struct {
	Name   string
	OK     bool
	Detail string
}

// Report 是一次完整验收的结构化结果，cmd/firewalld 与 Go 测试共用。
type Report struct {
	Checks []Check

	RulesTotal int
	Effective  int
	Shadowed   int

	Conns         int
	SequentialBad int
	ConcurrentBad int
	StressN       int
	StressBad     int

	Latency LatencyStats

	EmptyAllowBad int
	EmptyDropBad  int
	EmptyLatency  LatencyStats

	RSSBytes      uint64
	RSSHWM        uint64
	HeapInuseByte uint64
}

func (r *Report) add(name string, ok bool, detail string) {
	r.Checks = append(r.Checks, Check{Name: name, OK: ok, Detail: detail})
}

// AllPass 报告所有验收项是否通过。
func (r *Report) AllPass() bool {
	for _, c := range r.Checks {
		if !c.OK {
			return false
		}
	}
	return len(r.Checks) > 0
}

func equalInt64(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func hitRange(hits []int64) (min, max int64) {
	min, max = hits[0], hits[0]
	for _, h := range hits[1:] {
		if h < min {
			min = h
		}
		if h > max {
			max = h
		}
	}
	return min, max
}

// RunAcceptance 跑除进程 RSS 之外的全部验收项（RSS 由 CheckRSS 补入，
// 这样 go test 二进制自身的内存不会被误当成转发进程的常驻内存）。
func RunAcceptance() *Report {
	r := &Report{}

	// 1) 300 条规则全部编译生效，且逐条探针都命中规则自身。
	rs := CanonicalRules()
	r.RulesTotal = len(rs)
	t, rep, err := Compile(rs, false)
	if err != nil {
		r.add("规则全部生效", false, "编译失败："+err.Error())
		return r
	}
	r.Effective = rep.Effective
	r.Shadowed = rep.Shadowed
	r.add("规则全部生效",
		rep.Total == ScenarioRules && rep.Effective == ScenarioRules &&
			rep.Shadowed == 0 && len(rep.Issues) == 0,
		fmt.Sprintf("输入 %d 条，索引生效 %d 条，遮蔽 %d 条，数据问题 %d 个",
			rep.Total, rep.Effective, rep.Shadowed, len(rep.Issues)))

	unreachable := 0
	for _, rule := range rs {
		d := t.Match(rule.Port, rule.Proto)
		if d.Action != Forward || d.RuleID != rule.ID || d.Container != rule.Container {
			unreachable++
		}
	}
	r.add("300 条规则逐条可命中", unreachable == 0,
		fmt.Sprintf("对每条规则用其自身键做 Match，未回到自身目标的规则 %d 条", unreachable))
	t.ResetCounters()

	// 2) 1200 条连接顺序回放，与独立线性参考实现逐条对账。
	conns := CanonicalConnections(rs)
	r.Conns = len(conns)
	const defaultContainer = "default-container"
	f := NewForwarder(t, defaultContainer)
	got := ReplaySequential(f, conns)
	bad := CompareRoutes(rs, false, defaultContainer, conns, got)
	r.SequentialBad = len(bad)
	totalHops := 0
	for _, g := range got {
		totalHops += g.Hops
	}
	r.add("1200 连接走错容器为 0",
		len(bad) == 0 && totalHops == ScenarioConns,
		fmt.Sprintf("顺序回放 %d 条连接，与朴素线性参考不一致 %d 条；转发总跳数 %d（修复后每条直达 1 跳）",
			len(conns), len(bad), totalHops))

	wantHits, wantMiss := ExpectedCounts(rs, false, defaultContainer, conns)
	seqHits := t.SnapshotHits()
	hmin, hmax := hitRange(seqHits)
	countOK := equalInt64(seqHits, wantHits) && t.MissCount() == wantMiss
	r.add("顺序观测命中数与实际一致", countOK,
		fmt.Sprintf("每规则命中计数区间 [%d,%d]（预期每条 4），未命中 %d（预期 0）",
			hmin, hmax, t.MissCount()))

	// 3) 单连接匹配延迟（逐次测量分位 + 紧循环均摊）。
	r.Latency = MeasureMatchLatency(t, conns, 200_000)
	latOK := r.Latency.P99 <= LatencyBudget && r.Latency.BulkNSOp <= int64(LatencyBudget)
	r.add("单连接匹配 ≤ 0.01ms", latOK,
		fmt.Sprintf("200000 次逐次测量 p50=%s p99=%s p999=%s max=%s；紧循环均摊 %d ns/op，预算 %d ns",
			r.Latency.P50, r.Latency.P99, r.Latency.P999, r.Latency.Max,
			r.Latency.BulkNSOp, LatencyBudget.Nanoseconds()))

	// 4) 并发转发：1200 条规范流量 + 50000 条混合流量，计数向量对账。
	ct, _, err := Compile(rs, false)
	if err != nil {
		r.add("并发转发命中数一致", false, "并发表编译失败："+err.Error())
		return r
	}
	cf := NewForwarder(ct, defaultContainer)
	workers := runtime.GOMAXPROCS(0)

	cgot := ReplayConcurrent(cf, conns, workers)
	cbad := CompareRoutes(rs, false, defaultContainer, conns, cgot)
	r.ConcurrentBad = len(cbad)
	chits := ct.SnapshotHits()
	countConcOK := len(cbad) == 0 && equalInt64(chits, wantHits) && ct.MissCount() == 0
	cmin, cmax := hitRange(chits)
	r.add("并发 1200 连接路由与计数一致", countConcOK,
		fmt.Sprintf("%d 个 worker 并发：路由不一致 %d 条；每规则计数区间 [%d,%d]，未命中 %d",
			workers, len(cbad), cmin, cmax, ct.MissCount()))

	const stressN = 50_000
	stress := StressConnections(stressN, 20261212, rs)
	r.StressN = stressN
	ct.ResetCounters()
	sgot := ReplayConcurrent(cf, stress, workers)
	sbad := CompareRoutes(rs, false, defaultContainer, stress, sgot)
	r.StressBad = len(sbad)
	shits := ct.SnapshotHits()
	swantHits, swantMiss := ExpectedCounts(rs, false, defaultContainer, stress)
	stressOK := len(sbad) == 0 && equalInt64(shits, swantHits) && ct.MissCount() == swantMiss
	r.add("并发混合流量 50000 条对账一致", stressOK,
		fmt.Sprintf("其中约 20%% 为表外未命中流量；路由不一致 %d 条；计数向量逐条相等，未命中观测 %d / 实际 %d",
			len(sbad), ct.MissCount(), swantMiss))

	// 5) 空规则表边界：默认放行与默认丢弃两个方向都不退化。
	emptyAllow, _, err := Compile(nil, false)
	if err != nil {
		r.add("空规则表边界", false, "空表编译失败："+err.Error())
		return r
	}
	emptyConns := StressConnections(10_000, 777, nil)
	ef := NewForwarder(emptyAllow, "empty-default")
	egot := ReplaySequential(ef, emptyConns)
	ebad := CompareRoutes(nil, false, "empty-default", emptyConns, egot)
	r.EmptyAllowBad = len(ebad)
	emptyMissOK := emptyAllow.MissCount() == int64(len(emptyConns))

	emptyDrop, _, err := Compile(nil, true)
	if err != nil {
		r.add("空规则表边界", false, "空表编译失败："+err.Error())
		return r
	}
	edf := NewForwarder(emptyDrop, "ignored")
	edgot := ReplaySequential(edf, emptyConns)
	edbad := CompareRoutes(nil, true, "ignored", emptyConns, edgot)
	r.EmptyDropBad = len(edbad)
	emptyDropOK := emptyDrop.MissCount() == int64(len(emptyConns))

	r.EmptyLatency = MeasureMatchLatency(emptyAllow, emptyConns, 50_000)
	emptyLatOK := r.EmptyLatency.BulkNSOp <= int64(LatencyBudget)
	r.add("空规则表边界不退化",
		r.EmptyAllowBad == 0 && r.EmptyDropBad == 0 && emptyMissOK && emptyDropOK && emptyLatOK,
		fmt.Sprintf("空表默认放行回放 10000 条不一致 %d、默认丢弃不一致 %d；两表未命中计数均为 10000；空表匹配均摊 %d ns/op",
			r.EmptyAllowBad, r.EmptyDropBad, r.EmptyLatency.BulkNSOp))

	// 6) 骨架既有 API 语义保持不变，且旧入口 Decide 也补上协议归一化。
	legacy := []Rule{{Port: 80, Proto: "tcp"}, {Port: 22, Proto: "tcp", Drop: true}}
	legacyOK := !Decide(legacy, 80, "tcp", true) &&
		Decide(legacy, 22, "tcp", false) &&
		Decide(legacy, 443, "tcp", true) &&
		Shadows([]Rule{{Port: 80, Proto: "tcp"}, {Port: 80, Proto: "tcp"}}) == 1 &&
		Shadows(nil) == 0 &&
		Decide(nil, 80, "tcp", true) == true &&
		Decide(nil, 80, "tcp", false) == false &&
		// 大小写/空白不再导致旧入口失配：80 规则 Drop=false，应放行；22 丢弃。
		!Decide(legacy, 80, " TCP ", true) &&
		Decide(legacy, 22, "TCP", false)
	r.add("既有 Decide/Shadows API 兼容且归一化", legacyOK,
		"原 firewall_test.go 四个断言、空表调用与大小写归一化全部符合预期")

	return r
}

// CheckRSS 补入进程常驻内存验收项（按 /proc/self/status 的 VmRSS）。
// 验收跑到这里时，前面的延迟采样/压测数组都已不可达；先强制 GC 并
// 把空闲堆页归还操作系统，再读稳态 VmRSS，避免把一次性探针的峰值
// 页面当成转发进程的常驻内存。
func (r *Report) CheckRSS() {
	runtime.GC()
	debug.FreeOSMemory()
	rss, hwm, ok := RSSBytes()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	r.HeapInuseByte = ms.HeapInuse
	if !ok {
		r.add("常驻内存 ≤ 16MB", false, "当前平台无法读取 /proc/self/status")
		return
	}
	r.RSSBytes, r.RSSHWM = rss, hwm
	r.add("常驻内存 ≤ 16MB", rss <= MemoryBudget,
		fmt.Sprintf("VmRSS=%.2f MiB（预算 16 MiB），VmHWM=%.2f MiB，HeapInuse=%.2f MiB",
			float64(rss)/(1<<20), float64(hwm)/(1<<20), float64(ms.HeapInuse)/(1<<20)))
}

// String 输出人读的验收报告。
func (r *Report) String() string {
	var b strings.Builder
	b.WriteString("============================================================\n")
	b.WriteString(" gosec firewall · 规则转发验收\n")
	b.WriteString(fmt.Sprintf(" 规则表 %d 条（tcp 150 + udp 150），目标容器 %d 个，连接 %d 条\n",
		r.RulesTotal, ScenarioContainers, r.Conns))
	b.WriteString("============================================================\n")
	for _, c := range r.Checks {
		mark := "PASS"
		if !c.OK {
			mark = "FAIL"
		}
		b.WriteString(fmt.Sprintf("[%s] %s\n       %s\n", mark, c.Name, c.Detail))
	}
	b.WriteString("------------------------------------------------------------\n")
	b.WriteString(fmt.Sprintf(" 匹配延迟：p50=%s p99=%s p999=%s max=%s 均摊 %d ns/op\n",
		r.Latency.P50, r.Latency.P99, r.Latency.P999, r.Latency.Max, r.Latency.BulkNSOp))
	if r.RSSBytes > 0 {
		b.WriteString(fmt.Sprintf(" 常驻内存：VmRSS=%.2f MiB VmHWM=%.2f MiB HeapInuse=%.2f MiB\n",
			float64(r.RSSBytes)/(1<<20), float64(r.RSSHWM)/(1<<20), float64(r.HeapInuseByte)/(1<<20)))
	}
	if r.AllPass() {
		b.WriteString("验收结果：全部通过（规则全生效 / 错容器 0 / 延迟与内存达标 / 空表不退化 / 并发计数一致）\n")
	} else {
		b.WriteString("验收结果：存在失败项，见上方 [FAIL]\n")
	}
	b.WriteString("============================================================\n")
	return b.String()
}

// Print 把报告写到 w。
func (r *Report) Print(w io.Writer) {
	fmt.Fprint(w, r.String())
}
