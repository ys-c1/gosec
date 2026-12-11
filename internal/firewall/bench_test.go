package firewall

import "testing"

// BenchmarkTableMatchIndex 测量修复后哈希索引的单连接匹配开销。
// 验收线 0.01ms/次（10000ns），实测约几十 ns、0 分配。
func BenchmarkTableMatchIndex(b *testing.B) {
	rs := CanonicalRules()
	tab, _, err := Compile(rs, false)
	if err != nil {
		b.Fatal(err)
	}
	keys := CanonicalConnections(rs)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c := keys[i%len(keys)]
		d := tab.Match(c.Port, c.Proto)
		if d.RuleID == 0 {
			b.Fatal("规范流量必须命中")
		}
	}
}

// BenchmarkTableMatchMiss 测量未命中路径（含原子 miss 计数）。
func BenchmarkTableMatchMiss(b *testing.B) {
	rs := CanonicalRules()
	tab, _, err := Compile(rs, false)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = tab.Match(40000+i%20000, "tcp")
	}
}

// BenchmarkLegacyDecideLinear 是骨架旧路径的对照：每条连接线性扫描
// 最多 300 条规则，用于量化索引化带来的延迟下降。
func BenchmarkLegacyDecideLinear(b *testing.B) {
	rs := CanonicalRules()
	keys := CanonicalConnections(rs)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c := keys[i%len(keys)]
		_ = Decide(rs, c.Port, c.Proto, false)
	}
}

// BenchmarkForwardConcurrent 测量并发转发热路径（含计时与原子计数）。
func BenchmarkForwardConcurrent(b *testing.B) {
	f, rs := newCanonicalForwarder(b, false)
	keys := CanonicalConnections(rs)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			c := keys[i%len(keys)]
			i++
			r := f.Forward(c)
			if r.Container == "" {
				b.Fatal("规范流量必须路由到容器")
			}
		}
	})
}

// BenchmarkCompile300 测量 300 条规则编译建索引的一次性开销。
func BenchmarkCompile300(b *testing.B) {
	rs := CanonicalRules()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := Compile(rs, false); err != nil {
			b.Fatal(err)
		}
	}
}
