package ptrace

import "time"

// LatencyStats 是附加判定热路径的延迟统计。
type LatencyStats struct {
	// Requests 参与循环的请求样本数（循环取用）。
	Requests int
	// Batches 批次数。
	Batches int
	// BatchSize 每批调用 Decide 的次数。
	BatchSize int
	// Total 所有批次的墙钟总耗时。
	Total time.Duration
	// Avg 全部调用的平均单次耗时。
	Avg time.Duration
	// WorstBatchAvg 最差一批的“批内单次平均”，
	// 用批内均摊避免逐次 time.Now 的计时开销，也能暴露调度停顿。
	WorstBatchAvg time.Duration
	// Checksum 消费判定结果的汇总值，防止编译器把循环优化掉。
	Checksum uint64
}

// MeasureDecisionLatency 分批次循环调用 g.Decide，请求在 requests 中
// 循环取用。判定本身是纯值计算，实测应为纳秒级，远低于 0.02ms 预算。
func MeasureDecisionLatency(g *Gate, requests []AttachRequest, batches, batchSize int) LatencyStats {
	stats := LatencyStats{Requests: len(requests), Batches: batches, BatchSize: batchSize}
	if len(requests) == 0 || batches <= 0 || batchSize <= 0 {
		return stats
	}
	var total time.Duration
	var worst time.Duration
	var checksum uint64
	for b := 0; b < batches; b++ {
		start := time.Now()
		for i := 0; i < batchSize; i++ {
			d := g.Decide(requests[i%len(requests)])
			if d.Allow {
				checksum |= 1 << uint(i&63)
			}
			checksum += uint64(d.Reason) * 2654435761
		}
		elapsed := time.Since(start)
		total += elapsed
		if batchAvg := elapsed / time.Duration(batchSize); batchAvg > worst {
			worst = batchAvg
		}
	}
	calls := batches * batchSize
	stats.Total = total
	stats.Avg = total / time.Duration(calls)
	stats.WorstBatchAvg = worst
	stats.Checksum = checksum
	return stats
}
