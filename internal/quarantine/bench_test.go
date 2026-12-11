package quarantine

import "testing"

// benchSink 是包级防优化汇点：ShouldHold/Releasable 是可内联纯函数，
// 结果写入包级变量可确保基准循环不被编译器整体消除。
var benchSink bool

func benchDataset() []Item {
	return ticketDataset()
}

// BenchmarkShouldHoldSilentEmpty 测量最热的边界判定：静默 + 空原因。
func BenchmarkShouldHoldSilentEmpty(b *testing.B) {
	it := Item{ID: 1, Silent: true} // Reason 为空
	b.ReportAllocs()
	var sink bool
	for i := 0; i < b.N; i++ {
		sink = ShouldHold(it)
	}
	benchSink = sink
}

// BenchmarkShouldHoldMix 在 1500 个真实工单对象的混合数据集上循环判定，
// 输出 ns/op 与 allocs/op（预期均为 0）。
func BenchmarkShouldHoldMix(b *testing.B) {
	items := benchDataset()
	b.ReportAllocs()
	var holds int
	for i := 0; i < b.N; i++ {
		if ShouldHold(items[i%len(items)]) {
			holds++
		}
	}
	benchSink = holds > 0
}

// BenchmarkReleasableApproved 测量“能否恢复”的完整谓词（含批准位）。
func BenchmarkReleasableApproved(b *testing.B) {
	it := Item{ID: 2, Silent: true, Reason: "reviewed"}
	b.ReportAllocs()
	var sink bool
	for i := 0; i < b.N; i++ {
		sink = Releasable(it, true)
	}
	benchSink = sink
}

// BenchmarkEvaluateBatch 测量整批 1500 对象的分流汇总（含 ID 列表分配）。
func BenchmarkEvaluateBatch(b *testing.B) {
	items := benchDataset()
	b.ReportAllocs()
	var n int
	for i := 0; i < b.N; i++ {
		v := Evaluate(items)
		n += v.Hold
	}
	benchSink = n > 0
}

// BenchmarkZoneStatus 测量并发台账的读观测路径（RLock + map 查找）。
func BenchmarkZoneStatus(b *testing.B) {
	z := NewZone()
	items := benchDataset()
	if rep := z.Ingest(items); rep.Ingested != len(items) {
		b.Fatalf("入库失败：%+v", rep)
	}
	b.ReportAllocs()
	b.ResetTimer()
	var st Status
	var ok bool
	for i := 0; i < b.N; i++ {
		st, ok = z.Status(i%len(items) + 1)
	}
	if !ok || st != StatusHeld && st != StatusReleased && st != StatusPending {
		b.Fatalf("观测状态异常：%s ok=%v", st, ok)
	}
}

// BenchmarkZoneReleaseHeld 测量完整放行判定路径（加锁 + 重算规则 + 拒绝计数）：
// 对一个静默空原因对象反复带批准放行，每次都必须走 HOLD_BLOCKED 拒绝分支。
// 该路径同样远低于 0.02ms 预算，且 0 allocs/op。
func BenchmarkZoneReleaseHeld(b *testing.B) {
	z := NewZone()
	if rep := z.Ingest([]Item{{ID: 1, Silent: true}}); rep.Held != 1 || rep.Ingested != 1 {
		b.Fatalf("入库失败：%+v", rep)
	}
	b.ReportAllocs()
	b.ResetTimer()
	var outcome Outcome
	for i := 0; i < b.N; i++ {
		res, _ := z.Release(1, true)
		outcome = res.Outcome
	}
	if outcome != OutcomeHoldBlocked {
		b.Fatalf("隔离对象放行结论异常：%s", outcome)
	}
	benchSink = outcome == OutcomeHoldBlocked
}
