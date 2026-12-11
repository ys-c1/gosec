package entropy

import (
	"sort"
	"sync/atomic"
	"time"
)

// LatencyStats 是水位判定热路径的实测耗时分布。
type LatencyStats struct {
	// BulkOps 是整批吞吐测量的判定次数。
	BulkOps int
	// BulkMean 是整批测量的单次平均耗时（循环结果写入 atomic sink，
	// 编译器无法把整段判定常量折叠掉）。
	BulkMean time.Duration
	// SampleN 是逐次计时的样本数。
	SampleN int
	// Mean 是逐次样本的平均耗时（计时器口径，偏保守）。
	Mean time.Duration
	// P50 / P99 / Max 来自逐次采样，用于观察尾延迟。
	P50 time.Duration
	P99 time.Duration
	Max time.Duration
	// Budget 是验收上界（10µs = 0.01ms）。
	Budget time.Duration
}

// WithinBudget 报告均值与 P99 是否都在验收预算内。
func (l LatencyStats) WithinBudget() bool {
	return l.Mean <= l.Budget && l.P99 <= l.Budget
}

// MeasureDecisionLatency 实测包级 Sufficient 判定的耗时。
//
// 两段测量互相印证：
//   - 整批循环（默认 100 万次）把每次判定结果累加进一个 atomic sink，
//     防止编译器因状态为编译期常量而消除循环，得到贴近 benchmark
//     口径的 BulkMean；
//   - 再对最多 10 万次判定逐次计时，得到 Mean/P50/P99/Max。逐次
//     窗口包含一次时钟读取，因此是偏保守的上界。
//
// 判定本身只有字段比较与分支，不碰锁、不分配、不系统调用。
func MeasureDecisionLatency(operations int) LatencyStats {
	if operations <= 0 {
		operations = 1_000_000
	}
	// race 插桩下把百万级循环缩到十万级：判定结论与分位证据不变，
	// 但保证 make race 在平台 180s 验证窗口内从容完成。
	if raceBuild && operations > 100_000 {
		operations = 100_000
	}
	cases := []State{
		{Bits: 32, LowMark: DefaultLowMarkBits},                     // 事故现场：32 < 128
		{Bits: DefaultLowMarkBits - 1, LowMark: DefaultLowMarkBits}, // 阈值前一位
		{Bits: DefaultLowMarkBits, LowMark: DefaultLowMarkBits},     // 恰好等于阈值
		{Bits: 200, LowMark: DefaultLowMarkBits},                    // 水位之上
	}

	// 预热，抹平首次执行的指令缓存与分支预测开销。
	var sink atomic.Uint64
	for i := 0; i < 10_000; i++ {
		if Sufficient(cases[i%len(cases)]) {
			sink.Add(1)
		}
	}

	// 整批均值：atomic sink 使循环与判定不可被优化删除。
	start := time.Now()
	for i := 0; i < operations; i++ {
		if Sufficient(cases[i%len(cases)]) {
			sink.Add(1)
		}
	}
	bulkTotal := time.Since(start)
	bulkMean := bulkTotal / time.Duration(operations)
	_ = sink.Load() // 确保 sink 被观测

	// 逐次采样求分位（2 万样本足以稳定估计 P50/P99，且把瞬时
	// 分配压到 ~160KB，避免抬高进程峰值常驻内存）。
	sampleN := operations
	if sampleN > 20_000 {
		sampleN = 20_000
	}
	if raceBuild && sampleN > 10_000 {
		sampleN = 10_000
	}
	durations := make([]time.Duration, 0, sampleN)
	var sampleOK bool
	for i := 0; i < sampleN; i++ {
		t0 := time.Now()
		sampleOK = Sufficient(cases[i%len(cases)])
		durations = append(durations, time.Since(t0))
	}
	_ = sampleOK
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })

	var sum time.Duration
	for _, d := range durations {
		sum += d
	}
	quantile := func(q float64) time.Duration {
		idx := int(float64(len(durations)-1) * q)
		if idx < 0 {
			idx = 0
		}
		if idx >= len(durations) {
			idx = len(durations) - 1
		}
		return durations[idx]
	}

	return LatencyStats{
		BulkOps:  operations,
		BulkMean: bulkMean,
		SampleN:  sampleN,
		Mean:     sum / time.Duration(len(durations)),
		P50:      quantile(0.50),
		P99:      quantile(0.99),
		Max:      durations[len(durations)-1],
		Budget:   DecisionBudget,
	}
}
