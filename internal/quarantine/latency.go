package quarantine

import "time"

// LatencyBudgetNS 是验收要求的单对象判定上限：0.02 毫秒 = 20 微秒 = 20000 纳秒。
// 纯谓词判定在现代 CPU 上为纳秒量级，留有约四个数量级的余量。
const LatencyBudgetNS int64 = 20_000

// LatencyReport 是判定热路径的测速结果（时间单位均为纳秒）。
type LatencyReport struct {
	Calls     int     // 总判定次数 = len(items) * rounds
	Passes    int     // 数据集重复轮数
	TotalNS   int64   // 全部判定的聚合墙钟耗时
	AvgNS     float64 // 单次判定的聚合平均耗时（硬门槛口径）
	MinNS     int64   // 逐次采样到的最小单次耗时（含 time.Now 计时开销）
	MaxNS     int64   // 逐次采样到的最大单次耗时（含计时开销，仅作观测）
	HoldCheck int     // 测速循环中 ShouldHold=true 的累计次数，用于校验数据集与优化未生效
}

// MeasureShouldHold 在 items 上重复 rounds 轮执行 ShouldHold，测量判定热路径。
//
// 硬指标采用“总耗时 / 总调用数”的聚合平均：单次 time.Now 计时本身有数十纳秒
// 开销，逐次计时会放大真实判定耗时；聚合法在百万级调用上稳定且可重复，
// 也是 benchmark ns/op 的同一口径。返回的 HoldCheck 同时充当编译器防优化
// 校验和：调用方应断言它等于每轮隔离数 × rounds。
func MeasureShouldHold(items []Item, rounds int) LatencyReport {
	if rounds < 1 {
		rounds = 1
	}
	if len(items) == 0 {
		return LatencyReport{Passes: rounds}
	}

	// 预热：触发内联、分支预测与指令缓存稳定。
	holdsPerPass := 0
	for _, it := range items {
		if ShouldHold(it) {
			holdsPerPass++
		}
	}

	calls := len(items) * rounds
	start := time.Now()
	holds := 0
	for r := 0; r < rounds; r++ {
		for _, it := range items {
			if ShouldHold(it) {
				holds++
			}
		}
	}
	totalNS := time.Since(start).Nanoseconds()

	rep := LatencyReport{
		Calls:     calls,
		Passes:    rounds,
		TotalNS:   totalNS,
		AvgNS:     float64(totalNS) / float64(calls),
		HoldCheck: holds,
	}

	// 小样本逐次计时，给出真实单次量级的上下界（计时开销使数字偏保守）。
	const sampleCalls = 4096
	n := sampleCalls
	if n > calls {
		n = calls
	}
	minNS := int64(1 << 62)
	maxNS := int64(0)
	for i := 0; i < n; i++ {
		it := items[i%len(items)]
		t0 := time.Now()
		_ = ShouldHold(it)
		d := time.Since(t0).Nanoseconds()
		if d < minNS {
			minNS = d
		}
		if d > maxNS {
			maxNS = d
		}
	}
	rep.MinNS = minNS
	rep.MaxNS = maxNS

	// 预热结果仅用于让 holdsPerPass 被使用（也便于调用方交叉核对）。
	_ = holdsPerPass
	return rep
}

// WithinLatencyBudget 判断平均判定耗时是否满足 0.02ms 预算。
func (r LatencyReport) WithinLatencyBudget() bool {
	return r.AvgNS <= float64(LatencyBudgetNS)
}
