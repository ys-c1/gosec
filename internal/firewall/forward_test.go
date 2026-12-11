package firewall

import (
	"runtime"
	"sync"
	"testing"
)

const testDefaultContainer = "default-container"

func newCanonicalForwarder(tb testing.TB, def bool) (*Forwarder, []Rule) {
	tb.Helper()
	rs := CanonicalRules()
	tab, rep, err := Compile(rs, def)
	if err != nil {
		tb.Fatalf("Compile: %v", err)
	}
	if rep.Effective != ScenarioRules {
		tb.Fatalf("生效规则 %d, want %d", rep.Effective, ScenarioRules)
	}
	return NewForwarder(tab, testDefaultContainer), rs
}

// 验收核心：1200 条连接在新路径上零走错容器，且每条规则命中 4 次。
func TestCanonicalReplayZeroMisroute(t *testing.T) {
	f, rs := newCanonicalForwarder(t, false)
	conns := CanonicalConnections(rs)
	if len(conns) != ScenarioConns {
		t.Fatalf("连接数 %d, want %d", len(conns), ScenarioConns)
	}

	got := ReplaySequential(f, conns)
	bad := CompareRoutes(rs, false, testDefaultContainer, conns, got)
	if len(bad) != 0 {
		t.Fatalf("走错容器/结论不一致的连接 %d 条，示例 ID=%v", len(bad), bad[:min(10, len(bad))])
	}

	wantHits, wantMiss := ExpectedCounts(rs, false, testDefaultContainer, conns)
	gotHits := f.Table().SnapshotHits()
	if !equalInt64(gotHits, wantHits) {
		t.Fatal("顺序回放计数向量与参考统计不一致")
	}
	for i, h := range gotHits {
		if h != 4 {
			t.Fatalf("规则 #%d 命中 %d 次, want 4", i+1, h)
		}
	}
	if miss := f.Table().MissCount(); miss != wantMiss || wantMiss != 0 {
		t.Fatalf("未命中 %d, want %d", miss, wantMiss)
	}

	// 每条结果都应是直达一跳。
	for _, g := range got {
		if g.Drop || g.Container == "" || g.Hops != 1 {
			t.Fatalf("规范流量每条都应直达容器: %+v", g)
		}
	}
}

// 并发转发：多 worker 处理同一批连接，路由结果与计数都必须和单线程
// 参考实现严格一致。go test -race 下额外验证无数据竞争。
func TestConcurrentHitCountsExact(t *testing.T) {
	f, rs := newCanonicalForwarder(t, false)
	conns := CanonicalConnections(rs)
	workers := runtime.GOMAXPROCS(0)

	got := ReplayConcurrent(f, conns, workers)
	if bad := CompareRoutes(rs, false, testDefaultContainer, conns, got); len(bad) != 0 {
		t.Fatalf("并发 1200 条有 %d 条路由不一致", len(bad))
	}
	wantHits, wantMiss := ExpectedCounts(rs, false, testDefaultContainer, conns)
	if gotHits := f.Table().SnapshotHits(); !equalInt64(gotHits, wantHits) {
		t.Fatal("并发后观测命中数与实际不一致")
	}
	if m := f.Table().MissCount(); m != wantMiss {
		t.Fatalf("并发未命中计数 %d, want %d", m, wantMiss)
	}

	// 更大的确定性混合流量（含表外未命中），多轮反复并发。
	stress := StressConnections(20_000, 987654321, rs)
	for round := 0; round < 5; round++ {
		f.Table().ResetCounters()
		results := ReplayConcurrent(f, stress, workers)
		if bad := CompareRoutes(rs, false, testDefaultContainer, stress, results); len(bad) != 0 {
			t.Fatalf("第 %d 轮混合流量有 %d 条不一致", round, len(bad))
		}
		want, wantMiss := ExpectedCounts(rs, false, testDefaultContainer, stress)
		if got := f.Table().SnapshotHits(); !equalInt64(got, want) {
			t.Fatalf("第 %d 轮计数向量不一致", round)
		}
		if m := f.Table().MissCount(); m != wantMiss {
			t.Fatalf("第 %d 轮未命中 %d, want %d", round, m, wantMiss)
		}
	}
}

// 并发结果与顺序结果逐条等价（下标对齐，无丢失/重复处理）。
func TestConcurrentMatchesSequential(t *testing.T) {
	f, rs := newCanonicalForwarder(t, false)
	conns := StressConnections(3000, 13579, rs)
	seq := ReplaySequential(f, conns)

	f.Table().ResetCounters()
	par := ReplayConcurrent(f, conns, 8)
	for i := range conns {
		if seq[i].Container != par[i].Container || seq[i].Drop != par[i].Drop ||
			seq[i].RuleID != par[i].RuleID {
			t.Fatalf("下标 %d 并发/顺序结果分歧: seq=%+v par=%+v", i, seq[i], par[i])
		}
	}
}

// 空规则表边界：默认放行走兜底容器，默认丢弃全部丢弃；
// 计数与参考一致，且匹配仍是 O(1) 哈希查找。
func TestEmptyTableBoundary(t *testing.T) {
	conns := StressConnections(10_000, 4242, nil)

	for _, def := range []bool{false, true} {
		tab, rep, err := Compile(nil, def)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Total != 0 || rep.Effective != 0 || rep.Shadowed != 0 {
			t.Fatalf("空表报告异常: %+v", rep)
		}
		f := NewForwarder(tab, "empty-default")
		got := ReplaySequential(f, conns)
		bad := CompareRoutes(nil, def, "empty-default", conns, got)
		if len(bad) != 0 {
			t.Fatalf("def=%v 空表回放 %d 条不一致", def, len(bad))
		}
		if tab.MissCount() != int64(len(conns)) {
			t.Fatalf("def=%v 未命中计数 %d, want %d", def, tab.MissCount(), len(conns))
		}
		for _, g := range got {
			if def {
				if !g.Drop || !g.Default {
					t.Fatalf("默认丢弃时空表连接应全部丢弃且标记 Default: %+v", g)
				}
			} else {
				if g.Drop || g.Container != "empty-default" || !g.Default || g.Hops != 1 {
					t.Fatalf("默认放行时空表连接应去兜底容器: %+v", g)
				}
			}
		}
	}

	// 旧 API 在空表上的边界语义。
	if Decide(nil, 80, "tcp", true) != true {
		t.Fatal("空表 + def=true 应返回丢弃")
	}
	if Decide(nil, 80, "tcp", false) != false {
		t.Fatal("空表 + def=false 应返回放行")
	}
	if Shadows(nil) != 0 {
		t.Fatal("空表 Shadows 应为 0")
	}
}

// 延迟预算：p99 与紧循环均摊都必须远低于 10µs。
// 用分位而不是 max 作门槛，避免本机调度抖动的单个样本误报。
func TestLatencyBudget(t *testing.T) {
	f, rs := newCanonicalForwarder(t, false)
	keys := CanonicalConnections(rs)
	st := MeasureMatchLatency(f.Table(), keys, 50_000)
	if st.P99 > LatencyBudget {
		t.Fatalf("p99 匹配耗时 %s 超过预算 %s（p50=%s max=%s）", st.P99, LatencyBudget, st.P50, st.Max)
	}
	if st.BulkNSOp > int64(LatencyBudget) {
		t.Fatalf("均摊 %d ns/op 超过预算 %d", st.BulkNSOp, LatencyBudget.Nanoseconds())
	}
	t.Logf("latency p50=%s p99=%s p999=%s max=%s bulk=%d ns/op",
		st.P50, st.P99, st.P999, st.Max, st.BulkNSOp)

	// 空表路径同样不退化。
	empty, _, err := Compile(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	emptyKeys := StressConnections(2000, 1, nil)
	est := MeasureMatchLatency(empty, emptyKeys, 10_000)
	if est.BulkNSOp > int64(LatencyBudget) {
		t.Fatalf("空表均摊 %d ns/op 超预算", est.BulkNSOp)
	}
}

// 小规模并发下计数器无丢失：每个 goroutine 处理固定分片，
// 结束后总数必须等于连接数。
func TestCounterTotalUnderConcurrency(t *testing.T) {
	f, rs := newCanonicalForwarder(t, false)
	const perWorker = 2000
	workers := 8
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(shard int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				r := rs[(shard*perWorker+i)%len(rs)]
				_ = f.Forward(Conn{ID: shard*perWorker + i, Proto: r.Proto, Port: r.Port})
			}
		}(w)
	}
	wg.Wait()

	var sum int64
	for _, h := range f.Table().SnapshotHits() {
		sum += h
	}
	sum += f.Table().MissCount()
	if want := int64(workers * perWorker); sum != want {
		t.Fatalf("计数总和 %d, want %d（并发计数丢失或重复）", sum, want)
	}
}
