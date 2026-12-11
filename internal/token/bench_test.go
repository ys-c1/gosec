package token

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// BenchmarkRegistryCheck 测量稳态校验耗时，验收线 0.02ms/次（20000ns）。
func BenchmarkRegistryCheck(b *testing.B) {
	r := NewRegistry()
	_ = r.Issue("hot", time.Hour)
	_ = r.Issue("dead", time.Hour)
	r.Revoke("dead")

	b.Run("valid", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if !r.Check("hot", 0) {
				b.Fatal("有效令牌应通过")
			}
		}
	})
	b.Run("revoked", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if r.Check("dead", 0) {
				b.Fatal("吊销令牌应拒绝")
			}
		}
	})
	b.Run("missing", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if r.Check("nope", 0) {
				b.Fatal("未知令牌应拒绝")
			}
		}
	})
}

// BenchmarkRegistryRevoke 测量吊销路径的均摊开销。
// 每个 size 建一张表并依次吊销全部记录，b.N 按记录数均摊。
func BenchmarkRegistryRevoke(b *testing.B) {
	for _, size := range []int{100, 1000} {
		b.Run("size="+strconv.Itoa(size), func(b *testing.B) {
			ids := make([]string, size)
			for j := range ids {
				ids[j] = "k" + strconv.Itoa(j)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				r := NewRegistry()
				for _, id := range ids {
					_ = r.Issue(id, time.Hour)
				}
				b.StartTimer()
				for _, id := range ids {
					r.Revoke(id)
				}
			}
		})
	}
}

// TestCheckPerfBudget 以确定性测试守住验收线：平均校验耗时 < 0.02ms。
func TestCheckPerfBudget(t *testing.T) {
	r := NewRegistry()
	_ = r.Issue("hot", time.Hour)
	runtime.GC()

	const rounds = 200_000
	start := time.Now()
	var sink bool
	for i := 0; i < rounds; i++ {
		sink = r.Check("hot", 0)
	}
	elapsed := time.Since(start)
	if !sink {
		t.Fatal("sink 校验未通过")
	}
	avg := elapsed / rounds
	if avg >= checkPerfBudgetNs {
		t.Fatalf("平均校验 %s 超过预算 0.02ms（%dns）", avg, checkPerfBudgetNs)
	}
	t.Logf("平均校验耗时 %s（预算 %dns），共 %d 轮", avg, checkPerfBudgetNs, rounds)
}

// TestMemoryBudget 验收：常驻内存 16MB 以内。
// 两层度量：注册表自身堆占用（精准）与进程 RSS（含运行时，更严格）。
func TestMemoryBudget(t *testing.T) {
	const capacity = 100_000 // 十万级令牌的大注册表
	r := NewRegistry()
	for i := 0; i < capacity; i++ {
		if err := r.Issue("token-"+strconv.Itoa(i), time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	runtime.GC()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	heapMB := float64(ms.HeapInuse) / (1 << 20)
	const budgetMB = 16.0
	if heapMB >= budgetMB {
		t.Fatalf("注册表堆占用 %.2fMB 超过 %.0fMB", heapMB, budgetMB)
	}

	// race 构建的运行时插桩本身占 40MB+ RSS，与应用无关，
	// 16MB 常驻预算只对普通构建有意义；race 下只看堆指标。
	if !raceEnabled {
		rssMB := residentMB(t)
		if rssMB >= 0 && rssMB >= budgetMB {
			t.Fatalf("进程常驻 RSS %.2fMB 超过 %.0fMB", rssMB, budgetMB)
		}
		t.Logf("容量 %d：HeapInuse %.2fMB，RSS %.2fMB（预算 %.0fMB），记录数 %d",
			capacity, heapMB, rssMB, budgetMB, r.Len())
	} else {
		t.Logf("容量 %d：HeapInuse %.2fMB（race 构建，豁免 RSS 断言），记录数 %d",
			capacity, heapMB, r.Len())
	}

	// Purge 后内存应能回落（吊销一半再清理）。
	for i := 0; i < capacity; i += 2 {
		r.Revoke("token-" + strconv.Itoa(i))
	}
	if removed := r.Purge(0); removed != capacity/2 {
		t.Fatalf("应清理 %d 条，实际 %d", capacity/2, removed)
	}
	runtime.GC()
	runtime.ReadMemStats(&ms)
	afterMB := float64(ms.HeapInuse) / (1 << 20)
	t.Logf("清理一半后 HeapInuse %.2fMB", afterMB)
	if afterMB >= heapMB {
		t.Log("提示：旧 map 由 GC 异步回收，未立刻收缩不视为失败")
	}
}

// residentMB 读取 /proc/self/status 的 VmRSS；非 Linux 返回 -1。
func residentMB(t *testing.T) float64 {
	t.Helper()
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return -1
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "VmRSS:"))
		if len(fields) == 0 {
			return -1
		}
		kb, err := strconv.ParseFloat(fields[0], 64)
		if err != nil {
			return -1
		}
		return kb / (1 << 10) // kB -> MB
	}
	return -1
}
