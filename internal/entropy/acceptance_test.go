package entropy

import (
	"context"
	"errors"
	"runtime"
	"runtime/debug"
	"sync"
	"testing"
	"time"
)

// TestEntropyAcceptance 逐条复现工单 29009 的验收口径，
// 与 cmd/entropyaudit 使用同一个 RunScenario，保证测试与回放证据同源：
//
//	[1] 水位不足即阻塞（32 < 128，Wait 不提前放行）；
//	[2] 300 个并发握手全部成功、失败为 0、密钥唯一且均在越线后生成；
//	[3] 判定耗时均值/P99 ≤ 0.01ms（实测数字写入日志）；
//	[4] 场景后 VmRSS ≤ 8MiB（-race 构建下只报告）；
//	[5] 并发读取水位一致（屏障读全等 + 并发读写单调）；
//	[6] 水位恰好等于阈值时判充足、Wait 立即返回、10 万次重复无退化；
//	[7] 端到端回放毫秒级完成，不复现 90 秒推迟。
func TestEntropyAcceptance(t *testing.T) {
	rep := RunScenario(context.Background(), DefaultScenarioOptions())

	t.Logf("[1/7] 事故现场：初始水位 %d 位、阈值 %d 位（32 < 128），注入序列 %v",
		rep.Opts.InitialBits, rep.Opts.LowMark, rep.Opts.FillSteps)
	t.Logf("[2/7] 握手：成功=%d/%d 失败=%d 唯一密钥=%d 等待 min=%s avg=%s max=%s",
		rep.Succeeded, rep.Opts.Connections, rep.Failed, rep.UniqueKeys,
		rep.MinWait, avgDuration(rep.SumWait, rep.Succeeded), rep.MaxWait)
	t.Logf("[3/7] 判定耗时：均值=%.2f ns/op P50=%s P99=%s Max=%s 预算=%s（race=%v）",
		float64(rep.Latency.Mean)/float64(time.Nanosecond), rep.Latency.P50, rep.Latency.P99,
		rep.Latency.Max, rep.Latency.Budget, raceBuild)
	t.Logf("[4/7] 内存：VmRSS=%.2f MiB VmHWM=%.2f MiB 预算=8 MiB",
		float64(rep.RSSBytes)/(1024*1024), float64(rep.HWMBytes)/(1024*1024))
	t.Logf("[5/7] 一致性：屏障读者=%d 读数=%d 全等=%v；并发序列单调=%v",
		rep.Consistency.Readers, rep.Consistency.PlateauValue,
		rep.Consistency.PlateauAllEqual, rep.Consistency.SequencesMonotonic)
	t.Logf("[6/7] 边界：等值充足=%v 等值 Wait=%s 10 万次稳定=%v",
		rep.Boundary.AtSufficient, rep.Boundary.WaitAtEquality, rep.Boundary.RepeatStable)
	t.Logf("[7/7] 端到端 Wall=%s，越线时刻=%v，最终水位=%d",
		rep.Wall, rep.CrossedAt, rep.FinalBits)

	for _, chk := range rep.Checks {
		t.Logf("验收项 [%s] ok=%v —— %s", chk.Name, chk.OK, chk.Detail)
		if !chk.OK {
			t.Errorf("验收项未通过：%s | %s", chk.Name, chk.Detail)
		}
	}
	if len(rep.Failures) > 0 {
		for i, f := range rep.Failures {
			if i >= 10 {
				t.Logf("……其余 %d 条失败省略", len(rep.Failures)-10)
				break
			}
			t.Logf("失败明细：%s", f)
		}
	}
	if !rep.OK {
		t.Fatal("熵池水位工单验收存在未通过项")
	}
}

// TestBoundaryExactThreshold 是“水位恰好等于阈值”边界的表驱动硬化：
// 前一位不足、等值充足、后一位充足，并覆盖小阈值与非法阈值。
func TestBoundaryExactThreshold(t *testing.T) {
	cases := []struct {
		name string
		bits int
		mark int
		want bool
	}{
		{"事故水位 32 对阈值 128", 32, 128, false},
		{"阈值前一位 127", 127, 128, false},
		{"恰好等于阈值 128", 128, 128, true},
		{"阈值后一位 129", 129, 128, true},
		{"大水位远超阈值", 200, 128, true},
		{"小阈值恰好等值 1==1", 1, 1, true},
		{"小阈值前一位 0<1", 0, 1, false},
		{"零阈值非法不充足", 128, 0, false},
		{"负阈值非法不充足", 128, -1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Sufficient(State{Bits: tc.bits, LowMark: tc.mark}); got != tc.want {
				t.Fatalf("Sufficient(Bits=%d, LowMark=%d)=%v，期望 %v",
					tc.bits, tc.mark, got, tc.want)
			}
			if got := Blocked(State{Bits: tc.bits, LowMark: tc.mark}); got == tc.want {
				t.Fatalf("Blocked(Bits=%d, LowMark=%d)=%v 与 Sufficient 语义矛盾",
					tc.bits, tc.mark, got)
			}
		})
	}

	// 等值点上 Wait 必须立即返回，不能有轮询延迟或退化。
	equal, err := NewPoolWithBits(128, 128)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := equal.Wait(ctx); err != nil {
		t.Fatalf("水位恰好等于阈值时 Wait 应立即放行，got %v", err)
	}

	// 低于阈值时阻塞，注入恰好 96 位（32+96=128）后放行。
	below, err := NewPoolWithBits(32, 128)
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	go func() {
		time.Sleep(30 * time.Millisecond)
		below.AddBits(96)
	}()
	if err := below.Wait(ctx2); err != nil {
		t.Fatalf("水位到达等值边界后 Wait 应放行，got %v", err)
	}
	if got := below.Bits(); got != 128 {
		t.Fatalf("放行后水位=%d，期望恰好 128", got)
	}
}

// TestWaitBlockingSemantics 验证 Wait 的阻塞/取消/广播唤醒语义。
func TestWaitBlockingSemantics(t *testing.T) {
	// 低水位 + 短超时：必须真的阻塞到 DeadlineExceeded。
	pool, err := NewPool(128)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = pool.Wait(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("低水位 Wait 应返回 DeadlineExceeded，got %v", err)
	}
	if elapsed := time.Since(start); elapsed < 25*time.Millisecond {
		t.Fatalf("Wait 未真正阻塞，仅经过 %s", elapsed)
	}

	// 取消路径：ctx 取消后 Wait 返回 Canceled，不留悬挂等待。
	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel2()
	}()
	if err := pool.Wait(ctx2); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx 取消应返回 Canceled，got %v", err)
	}

	// 广播唤醒：100 个等待者在等值注入后全部收到 nil。
	wake, err := NewPoolWithBits(0, 64)
	if err != nil {
		t.Fatal(err)
	}
	const waiters = 100
	var wg sync.WaitGroup
	errCh := make(chan error, waiters)
	for i := 0; i < waiters; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errCh <- wake.Wait(context.Background())
		}()
	}
	time.Sleep(50 * time.Millisecond) // 尽量让等待者先停在通道上（非必需，通道关闭是粘滞的）
	wake.AddBits(64)                  // 0+64 恰好等于阈值
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("100 个等待者未在 2s 内全部唤醒")
	}
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("广播唤醒后 Wait 返回错误：%v", err)
		}
	}
}

// TestConcurrentWatermarkConsistent 直接验证并发读取一致性，
// 并在 -race 下由竞态检测器背书。
func TestConcurrentWatermarkConsistent(t *testing.T) {
	rep := RunConsistencyProbe(64)
	if !rep.PlateauAllEqual {
		t.Fatalf("固定平台上 %d 个并发读者读数不一致：value=%d", rep.Readers, rep.PlateauValue)
	}
	if !rep.PlateauAllSufficient {
		t.Fatal("同一水位下并发读者的充足判定不一致")
	}
	if !rep.SequencesMonotonic {
		t.Fatal("并发读写中某读者观测到的水位序列回退（非单调）")
	}
	if !rep.AllValuesValid {
		t.Fatal("并发读取观测到非法水位值")
	}

	// 额外压力：32 个读者在写者持续注入期间反复取 Snapshot 并自洽判定。
	// 全部为有界循环（不使用无阻塞自旋），保证 -race 下也能快速结束。
	pool, _ := NewPool(1024)
	const stressReaders = 32
	const stressPerReader = 2000
	var wg sync.WaitGroup
	for r := 0; r < stressReaders; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < stressPerReader; k++ {
				snap := pool.Snapshot()
				if got := Sufficient(snap); got != (snap.Bits >= snap.LowMark) {
					t.Errorf("快照判定不自洽：%+v", snap)
					return
				}
			}
		}()
	}
	for i := 0; i < stressReaders*stressPerReader; i++ {
		pool.AddBits(1)
	}
	wg.Wait()
}

// TestDecisionLatencyBudget 把 0.01ms 预算变成可复跑的实测断言。
func TestDecisionLatencyBudget(t *testing.T) {
	stats := MeasureDecisionLatency(1_000_000)
	t.Logf("判定耗时实测：Mean=%.2f ns P50=%s P99=%s Max=%s（预算 %s）",
		float64(stats.Mean)/float64(time.Nanosecond), stats.P50, stats.P99, stats.Max, stats.Budget)
	if stats.Mean > DecisionBudget {
		t.Fatalf("平均判定耗时 %s 超过预算 %s（0.01ms）", stats.Mean, DecisionBudget)
	}
	// P99 的硬断言只在非 race 标准验收中启用；race 插桩会抬高单次耗时。
	if !raceBuild && stats.P99 > DecisionBudget {
		t.Fatalf("P99 判定耗时 %s 超过预算 %s（0.01ms）", stats.P99, DecisionBudget)
	}
}

// TestMemoryBudgetReport 在 300 次密钥生成后实测进程 RSS，
// 与工单“常驻内存 8MB 以内”的硬上限对齐。
func TestMemoryBudgetReport(t *testing.T) {
	pool, err := NewPoolWithBits(DefaultLowMarkBits, DefaultLowMarkBits) // 恰在阈值，不阻塞
	if err != nil {
		t.Fatal(err)
	}
	gen := NewKeyGenerator(pool)
	for i := 0; i < TicketConnections; i++ {
		gk, gerr := gen.Generate(context.Background())
		if gerr != nil {
			t.Fatalf("第 %d 次密钥生成失败：%v", i, gerr)
		}
		if len(gk.Key) != DefaultKeyBytes {
			t.Fatalf("密钥长度=%d，期望 %d 字节", len(gk.Key), DefaultKeyBytes)
		}
	}
	runtime.GC()
	debug.FreeOSMemory()
	rss, ok := ResidentMemoryBytes()
	hwm, _ := PeakResidentMemoryBytes()
	if !ok {
		t.Skip("非 Linux 环境无法读取 VmRSS")
	}
	t.Logf("300 次密钥生成后 VmRSS=%.2f MiB VmHWM=%.2f MiB（上限 8 MiB，race=%v）",
		float64(rss)/(1024*1024), float64(hwm)/(1024*1024), raceBuild)
	if !raceBuild && rss > MemoryBudgetBytes {
		t.Fatalf("VmRSS=%.2f MiB 超出 8 MiB 预算", float64(rss)/(1024*1024))
	}
}

func avgDuration(sum time.Duration, n int) time.Duration {
	if n <= 0 {
		return 0
	}
	return sum / time.Duration(n)
}

// BenchmarkSufficientBoundary 是等值边界判定的纯热路径基准，
// 可用 `go test -bench=BenchmarkSufficientBoundary ./internal/entropy` 复跑。
func BenchmarkSufficientBoundary(b *testing.B) {
	s := State{Bits: DefaultLowMarkBits, LowMark: DefaultLowMarkBits}
	for i := 0; i < b.N; i++ {
		_ = Sufficient(s)
	}
}

// BenchmarkPoolReady 是原子水位读取 + 判定的基准。
func BenchmarkPoolReady(b *testing.B) {
	p, err := NewPoolWithBits(DefaultLowMarkBits, DefaultLowMarkBits)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = p.Ready()
	}
}
