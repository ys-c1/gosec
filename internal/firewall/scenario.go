package firewall

import (
	"fmt"
	"math"
	"sort"
	"time"
)

// 题目给出的事故规模，验收夹具按这些数字构造。
const (
	// ScenarioRules 规则表条数。
	ScenarioRules = 300
	// ScenarioContainers 目标容器数。
	ScenarioContainers = 12
	// ScenarioConns 转发路径上的连接数。
	ScenarioConns = 1200
	// LatencyBudget 单连接匹配预算：0.01ms = 10µs。
	LatencyBudget = 10 * time.Microsecond
	// MemoryBudget 常驻内存预算：16MiB。
	MemoryBudget = 16 << 20
)

// CanonicalRules 生成验收用的 300 条规则。
//
// 前 150 条是 tcp/20000..20149，后 150 条是 udp/30000..30149，
// 结构化匹配键两两不同，因此编译后 300 条全部可独立命中。目标容器在
// app-01..app-12 之间按 i%12 轮转，每个容器承载 25 条规则。
func CanonicalRules() []Rule {
	rs := make([]Rule, ScenarioRules)
	for i := 0; i < ScenarioRules; i++ {
		var proto string
		var port int
		switch {
		case i < 150:
			proto = "tcp"
			port = 20000 + i
		default:
			proto = "udp"
			port = 30000 + (i - 150)
		}
		rs[i] = Rule{
			ID:        i + 1,
			Port:      port,
			Proto:     proto,
			Container: fmt.Sprintf("app-%02d", i%ScenarioContainers+1),
		}
	}
	return rs
}

// CanonicalConnections 生成 1200 条连接：按 j%300 轮转规则键，
// 每条规则恰好出现 4 次，因此修复后每条规则的观测命中数应精确为 4。
func CanonicalConnections(rs []Rule) []Conn {
	cs := make([]Conn, ScenarioConns)
	for j := 0; j < ScenarioConns; j++ {
		r := rs[j%len(rs)]
		cs[j] = Conn{ID: j + 1, Proto: r.Proto, Port: r.Port}
	}
	return cs
}

// StressConnections 用确定性 LCG 生成混合流量：约 80% 命中给定规则，
// 其余打到规则表之外的高端口，用于并发计数对账与空路径压力。
func StressConnections(n int, seed uint64, rs []Rule) []Conn {
	protos := [2]string{"tcp", "udp"}
	cs := make([]Conn, n)
	x := seed
	for i := 0; i < n; i++ {
		x = x*6364136223846793005 + 1442695040888963407
		if len(rs) > 0 && x%10 < 8 {
			r := rs[x%uint64(len(rs))]
			cs[i] = Conn{ID: i + 1, Proto: r.Proto, Port: r.Port}
		} else {
			cs[i] = Conn{
				ID:    i + 1,
				Proto: protos[(x>>32)%2],
				Port:  40000 + int(x%20000), // 40000..59999，与夹具端口不重叠
			}
		}
	}
	return cs
}

// LatencyStats 是单连接匹配耗时的分位数统计。
type LatencyStats struct {
	Samples int
	Min     time.Duration
	P50     time.Duration
	P99     time.Duration
	P999    time.Duration
	Max     time.Duration
	Mean    time.Duration
	// BulkNSOp 是紧循环均摊的单次匹配纳秒数，不受单次调度抖动影响。
	BulkNSOp int64
}

func percentile(sorted []time.Duration, q float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(q*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// MeasureMatchLatency 先预热，再逐次测量 samples 次 Match 的耗时并排序取分位，
// 最后跑 20 万次紧循环给出均摊 ns/op。keys 提供循环使用的匹配键。
func MeasureMatchLatency(t *Table, keys []Conn, samples int) LatencyStats {
	for i := 0; i < 10000; i++ {
		c := keys[i%len(keys)]
		t.Match(c.Port, c.Proto)
	}

	durations := make([]time.Duration, samples)
	var sum time.Duration
	for i := 0; i < samples; i++ {
		c := keys[i%len(keys)]
		start := time.Now()
		t.Match(c.Port, c.Proto)
		d := time.Since(start)
		durations[i] = d
		sum += d
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })

	const bulkN = 200_000
	bulkStart := time.Now()
	for i := 0; i < bulkN; i++ {
		c := keys[i%len(keys)]
		t.Match(c.Port, c.Proto)
	}
	bulk := time.Since(bulkStart)

	return LatencyStats{
		Samples:  samples,
		Min:      durations[0],
		P50:      percentile(durations, 0.50),
		P99:      percentile(durations, 0.99),
		P999:     percentile(durations, 0.999),
		Max:      durations[len(durations)-1],
		Mean:     sum / time.Duration(samples),
		BulkNSOp: int64(bulk / bulkN),
	}
}
