package authfail

import (
	"context"
	"flag"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var load = flag.Bool("load", false, "打开 12 万次失败的资源验收测试")

const loadFailures = 120_000

// 复现故障场景：同一来源一小时量级内 12 万次失败请求。
// 验收：失败数与实际次数对得上；达阈值后请求被延后；单核占用 <20%；常驻内存 <16MB。
func TestLoad120kFailures(t *testing.T) {
	if !*load {
		t.Skip("用 -load 打开资源验收测试")
	}

	t.Run("计数与实际一致", func(t *testing.T) {
		cfg := Config{
			Threshold:     5,
			WindowMs:      3_600_000, // 一小时窗口，保证全程不重置
			BaseBackoffMs: 1,         // 小档位，让 12 万次等待在测试内可跑完
			MaxBackoffMs:  8,
		}
		tr := New(cfg)

		start := time.Now()
		var last int64
		for i := 0; i < loadFailures; i++ {
			last = int64(tr.RecordFail("attacker"))
		}
		if last != loadFailures || tr.Fails("attacker") != loadFailures {
			t.Fatalf("失败数对不上: last=%d Fails=%d，期望 %d", last, tr.Fails("attacker"), loadFailures)
		}
		t.Logf("计数验收通过：%d 次失败全部累计，耗时 %v（旧实现停在 3）", loadFailures, time.Since(start))
	})

	t.Run("达阈值后请求被延后且低CPU", func(t *testing.T) {
		cfg := Config{
			Threshold:     5,
			WindowMs:      3_600_000,
			BaseBackoffMs: 1,
			MaxBackoffMs:  8,
		}
		tr := New(cfg)
		for i := 0; i < loadFailures; i++ {
			tr.RecordFail("attacker")
		}
		if d := tr.DelayMs("attacker"); d != cfg.MaxBackoffMs {
			t.Fatalf("远超阈值后应停在退避上限，delay=%dms，期望 %dms", d, cfg.MaxBackoffMs)
		}

		// 真实请求路径：Admit + 定时器 Wait，禁止自旋；worker 池避免定时器 goroutine 堆积。
		const workers = 32
		jobs := make(chan int, workers*2)
		var wg sync.WaitGroup
		var waited int64
		cpuStart := cpuTimeMs()
		wallStart := time.Now()
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range jobs {
					if allow, _ := tr.Admit("attacker"); !allow {
						atomic.AddInt64(&waited, 1)
						_ = tr.Wait(context.Background(), "attacker")
					}
				}
			}()
		}
		for i := 0; i < loadFailures; i++ {
			jobs <- i
		}
		close(jobs)
		wg.Wait()

		wall := time.Since(wallStart)
		cpuUsed := time.Duration(cpuTimeMs()-cpuStart) * time.Millisecond
		// 单核占用率 = 本进程 CPU 时间 / 墙上时间（折算为占满一个核的比例）。
		oneCorePct := float64(cpuUsed) / float64(wall) * 100

		t.Logf("延后请求数=%d / %d（全部命中退避）", waited, loadFailures)
		t.Logf("墙上耗时=%v 进程CPU=%v 折算单核占用=%.2f%%（验收线 20%%）", wall, cpuUsed, oneCorePct)

		if waited != loadFailures {
			t.Fatalf("仅 %d 次请求被延后，期望全部 %d 次", waited, loadFailures)
		}
		if oneCorePct >= 20 {
			t.Fatalf("单核占用 %.2f%%，验收要求 <20%%", oneCorePct)
		}
	})

	t.Run("常驻内存有界", func(t *testing.T) {
		// 单来源跟踪表（对应故障场景）的进程常驻内存。
		runtime.GC()
		before := residentBytes()
		tr := New(Config{Threshold: 5, WindowMs: 3_600_000, BaseBackoffMs: 1, MaxBackoffMs: 8})
		for i := 0; i < loadFailures; i++ {
			tr.RecordFail("attacker")
		}
		runtime.GC()
		after := residentBytes()
		rssMB := float64(after) / 1024 / 1024
		var growthMB float64
		if before > 0 && after >= before {
			growthMB = float64(after-before) / 1024 / 1024
		}
		t.Logf("单来源 %d 次失败后 进程RSS=%.3fMB 增量=%.3fMB（验收线 16MB），跟踪表条目=%d",
			loadFailures, rssMB, growthMB, tr.Sources())
		if rssMB >= 16 {
			t.Fatalf("常驻内存(RSS) %.3fMB，验收要求 <16MB", rssMB)
		}

		// 多来源压力：10 万个不同来源，靠 MaxSources 水位 + IdleMs 自动回收，
		// 表规模必须有界：每次在 1024 水位清扫后只保留最近一个时钟批次（2000 条以内）。
		const waterline, hardCap = 1024, 2048
		tr2 := New(Config{
			Threshold: 5, WindowMs: 3_600_000, BaseBackoffMs: 1, MaxBackoffMs: 8,
			IdleMs: 1, MaxSources: waterline,
		})
		clock := 0
		tr2.withClock(func() int { return clock })
		for i := 0; i < 100_000; i++ {
			if i%2000 == 0 {
				clock++ // 周期性推进时钟，让旧批次变空闲可回收
			}
			tr2.RecordFail(itoa(i))
		}
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		t.Logf("10 万来源涌入后跟踪表条目=%d（水位 %d，硬上限 %d），堆占用=%.3fMB",
			tr2.Sources(), waterline, hardCap, float64(ms.HeapAlloc)/1024/1024)
		if tr2.Sources() > hardCap {
			t.Fatalf("回收失效，跟踪表条目=%d 超过硬上限 %d", tr2.Sources(), hardCap)
		}
		if float64(ms.HeapAlloc)/1024/1024 >= 16 {
			t.Fatalf("多来源堆占用超过 16MB")
		}
	})
}

// itoa 不引 strconv，避免与测试包其它文件的导入风格冲突。
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
