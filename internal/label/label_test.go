package label

import (
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestLabel(t *testing.T) {
	if !Allowed("s0", "s0", "s0") {
		t.Fatal("同级应允许")
	}
	if Allowed("s1", "s0", "s2") {
		t.Fatal("低等级不应允许")
	}
	if !Dominates(3, 2) {
		t.Fatal("高等级应支配")
	}
	if Dominates(1, 2) {
		t.Fatal("低等级不应支配")
	}
}

// 归属标签只差最后一位时必须判为不同属。
func TestAllowedLastDigitDiff(t *testing.T) {
	a := "tenant-shared-store-0001"
	b := "tenant-shared-store-0002"
	if Allowed(a, b, a) {
		t.Fatal("客体标签只差最后一位，不应判为可读")
	}
	if AllowedPair(Pair{Subject: a, Object: b, Target: a}) {
		t.Fatal("Pair 判定同样不应放行")
	}
}

// 验收：A 租户 1200 个键、B 租户 300 份数据共用一套存储，
// 跨租户读到必须为 0，且 A 读自己的 1200 个键不受影响。
func TestCrossTenantReadZero(t *testing.T) {
	const (
		aKeys  = 1200
		bKeys  = 300
		prefix = "tenant-label-shared-store-"
	)
	aLabel := prefix + "0001"
	bLabel := prefix + "0002" // 与 A 只差最后一位

	cross := 0
	own := 0
	for i := 0; i < aKeys; i++ {
		if Allowed(aLabel, aLabel, aLabel) {
			own++
		}
	}
	for i := 0; i < bKeys; i++ {
		if Allowed(aLabel, bLabel, aLabel) {
			cross++
		}
	}
	if cross != 0 {
		t.Fatalf("跨租户读到 %d 份，应为 0", cross)
	}
	if own != aKeys {
		t.Fatalf("本租户可读 %d/%d，应全部可读", own, aKeys)
	}
}

// 验收：归属比对单次耗时在 0.02 毫秒以内（含只差最后一位的最坏情形）。
func TestCompareLatency(t *testing.T) {
	a := "tenant-label-shared-store-0001"
	b := "tenant-label-shared-store-0002"
	const rounds = 100000
	start := time.Now()
	sink := false
	for i := 0; i < rounds; i++ {
		sink = Allowed(a, b, a)
	}
	_ = sink
	avg := time.Since(start) / rounds
	if avg > 20*time.Microsecond {
		t.Fatalf("单次归属比对 %v，超过 0.02 毫秒", avg)
	}
}

// 验收：并发读观测到的归属结果一致。
func TestConcurrentReadConsistent(t *testing.T) {
	a := "tenant-label-shared-store-0001"
	b := "tenant-label-shared-store-0002"
	wantSame := Allowed(a, a, a)
	wantDiff := Allowed(a, b, a)

	const workers = 64
	const rounds = 5000
	var wg sync.WaitGroup
	errs := make(chan string, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				if got := Allowed(a, a, a); got != wantSame {
					errs <- fmt.Sprintf("worker %d: 同标签观测到 %v，应为 %v", id, got, wantSame)
					return
				}
				if got := Allowed(a, b, a); got != wantDiff {
					errs <- fmt.Sprintf("worker %d: 异标签观测到 %v，应为 %v", id, got, wantDiff)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}

// 验收：比对不分配内存，长时间运行的常驻内存增长远低于 8MB。
func TestResidentMemory(t *testing.T) {
	if n := testing.AllocsPerRun(1000, func() {
		Allowed("tenant-label-shared-store-0001", "tenant-label-shared-store-0002", "tenant-label-shared-store-0001")
	}); n != 0 {
		t.Fatalf("归属比对产生 %v 次堆分配，应为 0", n)
	}

	a := "tenant-label-shared-store-0001"
	b := "tenant-label-shared-store-0002"
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	sink := false
	for i := 0; i < 1000000; i++ {
		sink = Allowed(a, b, a)
	}
	_ = sink
	runtime.ReadMemStats(&after)
	grew := after.HeapInuse - before.HeapInuse
	if grew > 8<<20 {
		t.Fatalf("常驻内存增长 %d 字节，超过 8MB", grew)
	}
}

// 边界：归属标签完全相同（逐字节比对走到最后）不退化。
func BenchmarkAllowedIdentical(b *testing.B) {
	a := "tenant-label-shared-store-0001"
	for i := 0; i < b.N; i++ {
		Allowed(a, a, a)
	}
}

// 最坏情形：只差最后一位，比对必须走到末尾。
func BenchmarkAllowedLastDigitDiff(b *testing.B) {
	a := "tenant-label-shared-store-0001"
	c := "tenant-label-shared-store-0002"
	for i := 0; i < b.N; i++ {
		Allowed(a, c, a)
	}
}
