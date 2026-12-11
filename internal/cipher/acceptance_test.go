package cipher

import (
	"context"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// 验收预算。
const (
	negBudget = 50 * time.Microsecond // 0.05ms
	hsBudget  = 10 * time.Millisecond // 整个握手
	memBudget = 16 << 20              // 16MiB 常驻
)

// TestNegotiatePerfBudget 验收：协商在 0.05ms 内给出结果。
// 覆盖最坏输入——两端都是 40 种组合的全集，旧实现要试满 40 组。
// 两种口径都测：纯集合协商，以及“解析 ClientHello + 协商”的端到端口径。
func TestNegotiatePerfBudget(t *testing.T) {
	// 用一张轮转的集合表喂入，避免编译器把常量输入折叠掉。
	offers := make([]Offer, 64)
	for i := range offers {
		offers[i] = Offer(AllSuites())>>(i%8) | OfferOf(SuiteID(i%MaxSuites))
	}

	const rounds = 200_000
	var sink SuiteID
	start := time.Now()
	for i := 0; i < rounds; i++ {
		s, _ := Negotiate(offers[i%len(offers)], AllSuites())
		sink = s.ID
	}
	pure := time.Since(start) / rounds
	if sink > MaxSuites {
		t.Fatal("协商结果越界")
	}
	if pure >= negBudget {
		t.Fatalf("协商平均 %s 超过预算 %s", pure, negBudget)
	}

	// 端到端口径：真实网络报文的解析 + 协商。
	c, err := NewClient(Config{Offer: AllSuites()})
	if err != nil {
		t.Fatal(err)
	}
	ch := c.Hello()
	start = time.Now()
	for i := 0; i < rounds; i++ {
		peer, _, _, err := parseClientHello(ch)
		if err != nil {
			t.Fatal(err)
		}
		s, ok := Negotiate(AllSuites(), peer)
		if !ok {
			t.Fatal("全集对全集必须协商成功")
		}
		sink = s.ID
	}
	e2e := time.Since(start) / rounds
	if e2e >= negBudget {
		t.Fatalf("解析+协商平均 %s 超过预算 %s", e2e, negBudget)
	}
	t.Logf("协商平均 %s，解析+协商 %s（预算 %s），%d 轮，sink=%d",
		pure, e2e, negBudget, rounds, sink)
}

// TestHandshakePerfBudget 验收：完整握手 10ms 以内。
// 逐一覆盖全部 40 种组合——P-521 是最慢的组，边界必须按它来守。
func TestHandshakePerfBudget(t *testing.T) {
	if raceBuild {
		t.Skip("race 构建的插桩使 ECDH 慢一个数量级，10ms 预算在普通构建下验收")
	}
	ctx := context.Background()
	const samples = 20
	var worstMed time.Duration
	var worstMedSuite string
	var worstMax time.Duration
	var worstMaxSuite string
	for _, s := range Suites() {
		ds := make([]time.Duration, 0, samples)
		for i := 0; i < samples; i++ {
			// 计入客户端生成临时密钥的完整端到端路径。
			t0 := time.Now()
			c, err := NewClient(Config{Offer: OfferOf(s.ID)})
			if err == nil {
				_, _, err = Run(ctx, c, NewServer(Config{Offer: OfferOf(s.ID)}))
			}
			if err != nil {
				t.Fatalf("%s 握手失败：%v", s.Name, err)
			}
			ds = append(ds, time.Since(t0))
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		// 单次样本受共享机器上的调度抖动影响，预算按中位数与 p90 判定；
		// 最慢样本只记录不判定，否则验收会被与代码无关的 GC 停顿左右。
		if med := ds[len(ds)/2]; med > worstMed {
			worstMed, worstMedSuite = med, s.Name
		}
		if p90 := ds[len(ds)*9/10]; p90 >= hsBudget {
			t.Fatalf("%s 握手 p90 %s 超过预算 %s", s.Name, p90, hsBudget)
		}
		if last := ds[len(ds)-1]; last > worstMax {
			worstMax, worstMaxSuite = last, s.Name
		}
	}
	if worstMed >= hsBudget {
		t.Fatalf("最慢中位耗时 %s（%s）超过预算 %s", worstMed, worstMedSuite, hsBudget)
	}
	t.Logf("40 种组合全部达标；最慢中位 %s（%s），最慢单次 %s（%s），预算 %s",
		worstMed, worstMedSuite, worstMax, worstMaxSuite, hsBudget)
}

// TestHandshakeTimeoutFree 验收：高峰 300 个并发连接全部成功，超时数为 0。
func TestHandshakeTimeoutFree(t *testing.T) {
	const conns = 300
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		failures int
		slowest  time.Duration
	)
	start := time.Now()
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := NewClient(Config{Offer: AllSuites()})
			if err == nil {
				t0 := time.Now()
				_, _, err = Run(ctx, c, NewServer(Config{Offer: AllSuites()}))
				d := time.Since(t0)
				mu.Lock()
				if d > slowest {
					slowest = d
				}
				mu.Unlock()
			}
			if err != nil {
				mu.Lock()
				failures++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	total := time.Since(start)
	if failures != 0 {
		t.Fatalf("%d 个连接握手失败（超时或错误），超时必须为 0", failures)
	}
	t.Logf("%d 个并发握手全部成功，总耗时 %s，最慢单个 %s", conns, total, slowest)
}

// TestResidentMemoryBudget 验收：常驻内存 16MB 以内。
// 以一个长期服务端的视角度量：反复握手 5000 次后 RSS 不得越过预算。
func TestResidentMemoryBudget(t *testing.T) {
	if raceBuild {
		t.Skip("race 构建的运行时插桩抬高 RSS，常驻预算在普通构建下验收")
	}
	ctx := context.Background()
	srv := NewServer(Config{Offer: AllSuites()})
	for i := 0; i < 5000; i++ {
		c, err := NewClient(Config{Offer: AllSuites()})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := Run(ctx, c, srv); err != nil {
			t.Fatal(err)
		}
		srv = NewServer(Config{Offer: AllSuites()}) // 每连接一个服务端状态，旧的全部可回收
	}
	rss := residentBytes(t)
	if rss == 0 {
		t.Skip("无法读取 /proc/self/status，跳过 RSS 断言")
	}
	if rss >= memBudget {
		t.Fatalf("常驻 RSS %.2fMiB 超过 %dMiB 预算", float64(rss)/(1<<20), memBudget>>20)
	}
	t.Logf("5000 次握手后常驻 RSS %.2fMiB（预算 %dMiB）", float64(rss)/(1<<20), memBudget>>20)
}

func residentBytes(t *testing.T) uint64 {
	t.Helper()
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			return 0
		}
		kb, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			return 0
		}
		return kb * 1024
	}
	return 0
}

// BenchmarkNegotiate 展示协商成本与组合数无关：全集对全集也只有几十纳秒。
func BenchmarkNegotiate(b *testing.B) {
	hot := AllSuites()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		Negotiate(hot, hot)
	}
}

// BenchmarkHandshake 展示单次完整握手成本。
func BenchmarkHandshake(b *testing.B) {
	ctx := context.Background()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		c, err := NewClient(Config{Offer: AllSuites()})
		if err != nil {
			b.Fatal(err)
		}
		if _, _, err := Run(ctx, c, NewServer(Config{Offer: AllSuites()})); err != nil {
			b.Fatal(err)
		}
	}
}
