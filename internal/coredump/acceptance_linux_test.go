//go:build linux

package coredump

import (
	"testing"
	"time"
)

// 断言验收里最关键的三个数字，防止后续改动把指标悄悄拉回事故水平。
func TestAcceptanceNumbers(t *testing.T) {
	g := New(Config{DumpEnabled: true, Sensitive: true, Dir: t.TempDir()})

	// 1) 敏感进程判定一律拒绝。
	if d := g.Decide(); d.Dump {
		t.Fatalf("敏感进程不得放行：%+v", d)
	}

	// 2) 判定延迟上限 50µs（0.05ms）。
	const rounds = 50000
	best := time.Duration(1<<62 - 1)
	for trial := 0; trial < 5; trial++ {
		start := time.Now()
		for i := 0; i < rounds; i++ {
			sinkDecision = g.Decide()
		}
		if d := time.Since(start) / rounds; d < best {
			best = d
		}
	}
	if best >= 50*time.Microsecond {
		t.Fatalf("单次判定 %s 超过 0.05ms", best)
	}
	t.Logf("单次判定 %s / 上限 50µs", best)

	// 3) 常驻内存上限 8MB。
	const limit = 8 << 20
	if n := g.RetainedBytes(); n >= limit {
		t.Fatalf("常驻 %d 字节超过 8MB", n)
	}
	t.Logf("常驻内存 %d 字节 / 上限 %d 字节", g.RetainedBytes(), limit)
}
