package authfail

import (
	"context"
	"sync"
	"testing"
	"time"
)

func testCfg() Config {
	return Config{
		Threshold:     5,
		WindowMs:      60_000,
		BaseBackoffMs: 100,
		MaxBackoffMs:  100_000,
		IdleMs:        10_000,
		MaxSources:    8,
	}
}

// 失败数必须按来源分别累计，且与实际发生次数完全一致。
func TestRecordFailPerSource(t *testing.T) {
	tr := New(testCfg())
	for i := 0; i < 12; i++ {
		tr.RecordFail("A")
	}
	for i := 0; i < 3; i++ {
		tr.RecordFail("B")
	}
	if got := tr.Fails("A"); got != 12 {
		t.Fatalf("A 失败数=%d，期望 12", got)
	}
	if got := tr.Fails("B"); got != 3 {
		t.Fatalf("B 失败数=%d，期望 3", got)
	}
	if got := tr.Fails("nobody"); got != 0 {
		t.Fatalf("未知来源失败数=%d，期望 0", got)
	}
}

// 并发请求观测到的计数必须与实际发生次数相符（旧实现丢更新会停在小值）。
func TestConcurrentCountMatchesActual(t *testing.T) {
	tr := New(testCfg())
	const goroutines, perG = 64, 2000
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perG; i++ {
				tr.RecordFail("src")
			}
		}()
	}
	wg.Wait()
	want := goroutines * perG
	if got := tr.Fails("src"); got != want {
		t.Fatalf("并发失败数=%d，期望 %d（存在丢失更新）", got, want)
	}
}

// 边界：失败数刚好等于阈值这一点上必须开始延后，少一次则不延后。
func TestThresholdBoundary(t *testing.T) {
	tr := New(testCfg())
	for i := 0; i < tr.cfg.Threshold-1; i++ {
		tr.RecordFail("x")
	}
	if allow, _ := tr.Admit("x"); !allow {
		t.Fatal("阈值-1 时不应延后")
	}
	if d := tr.DelayMs("x"); d != 0 {
		t.Fatalf("阈值-1 时延=%dms，期望 0", d)
	}

	tr.RecordFail("x") // 此刻 fails == threshold
	if got := tr.Fails("x"); got != tr.cfg.Threshold {
		t.Fatalf("边界失败数=%d，期望 %d", got, tr.cfg.Threshold)
	}
	if allow, d := tr.Admit("x"); allow || d != 100*time.Millisecond {
		t.Fatalf("阈值边界应延后基础档，allow=%v delay=%v", allow, d)
	}
	if d := tr.DelayMs("x"); d != tr.cfg.BaseBackoffMs {
		t.Fatalf("边界延后天数=%dms，期望基础档 %dms", d, tr.cfg.BaseBackoffMs)
	}
}

// 超过阈值后退避按指数增长并被上限截断。
func TestExponentialBackoffCapped(t *testing.T) {
	cfg := testCfg()
	cfg.MaxBackoffMs = 800
	tr := New(cfg)
	want := []int{0, 0, 0, 0, 0, 100, 200, 400, 800, 800}
	for f, w := range want {
		if got := tr.backoffMs(f); got != w {
			t.Fatalf("fails=%d 延后=%dms，期望 %dms", f, got, w)
		}
	}
}

// Wait 必须真的阻塞约一个退避时长（定时器等待而非自旋），且 ctx 可取消。
func TestWaitBlocksAndCancellable(t *testing.T) {
	cfg := testCfg()
	cfg.BaseBackoffMs = 60
	tr := New(cfg)
	for i := 0; i < cfg.Threshold; i++ {
		tr.RecordFail("z")
	}
	start := time.Now()
	if err := tr.Wait(context.Background(), "z"); err != nil {
		t.Fatalf("Wait 意外返回错误: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 50*time.Millisecond {
		t.Fatalf("Wait 仅耗时 %v，期望被定时器阻塞", elapsed)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := tr.Wait(ctx, "z"); err == nil {
		t.Fatal("已取消的 ctx 应让 Wait 立即返回错误")
	}
}

// 窗口过期后计数整体清零，重新从 0 累计；未过期则保持。
func TestWindowReset(t *testing.T) {
	clock := 1000
	tr := New(testCfg()).withClock(func() int { return clock })
	for i := 0; i < 7; i++ {
		tr.RecordFail("w")
	}
	if tr.Fails("w") != 7 {
		t.Fatal("窗口内计数应保持 7")
	}
	clock += tr.cfg.WindowMs // 跳到窗口边界之外
	if got := tr.Fails("w"); got != 0 {
		t.Fatalf("窗口过期后失败数=%d，期望 0", got)
	}
	tr.RecordFail("w")
	if got := tr.Fails("w"); got != 1 {
		t.Fatalf("窗口重置后首次失败数=%d，期望 1", got)
	}
}

// 空闲来源必须被回收，保证跟踪表有界；活跃来源不受影响。
func TestIdleSweep(t *testing.T) {
	clock := 0
	tr := New(testCfg()).withClock(func() int { return clock })
	tr.RecordFail("idle1")
	tr.RecordFail("idle2")
	clock = tr.cfg.IdleMs
	tr.RecordFail("active") // 推进时间并刷新 active
	removed := tr.Sweep()
	if removed != 2 {
		t.Fatalf("回收数=%d，期望 2", removed)
	}
	if tr.Sources() != 1 || tr.Fails("active") != 1 {
		t.Fatalf("活跃来源应保留，sources=%d", tr.Sources())
	}
}

// 来源数达到 MaxSources 时自动触发回收，防止表无限增长。
func TestAutoSweepOnCap(t *testing.T) {
	clock := 0
	cfg := testCfg()
	cfg.MaxSources = 3
	cfg.IdleMs = 100
	tr := New(cfg).withClock(func() int { return clock })
	tr.RecordFail("a")
	tr.RecordFail("b")
	clock = cfg.IdleMs // a、b 变空闲
	tr.RecordFail("c")
	tr.RecordFail("d") // 达到 MaxSources，写入前触发回收
	if tr.Sources() > 3 {
		t.Fatalf("自动回收后来源数=%d，应不超过 MaxSources=3", tr.Sources())
	}
	if tr.Fails("a") != 0 || tr.Fails("b") != 0 {
		t.Fatal("空闲来源应已被自动回收")
	}
}

// 非法配置必须回退到安全默认值，而不是静默关闭保护。
func TestConfigDefaults(t *testing.T) {
	tr := New(Config{})
	if tr.cfg.Threshold <= 0 || tr.cfg.BaseBackoffMs <= 0 || tr.cfg.MaxBackoffMs < tr.cfg.BaseBackoffMs {
		t.Fatalf("非法配置未回退: %+v", tr.cfg)
	}
}
