// tokend 演示集中式令牌注册表的吊销/登出语义与性能预算。
// 运行：go run ./cmd/tokend
package main

import (
	"fmt"
	"os"
	"runtime"
	"time"

	"gosec/internal/token"
)

func main() {
	failed := false
	check := func(name string, ok bool, detail string) {
		mark := "PASS"
		if !ok {
			mark = "FAIL"
			failed = true
		}
		fmt.Printf("[%s] %s — %s\n", mark, name, detail)
	}

	r := token.NewRegistry()
	must := func(err error) {
		if err != nil {
			fmt.Fprintf(os.Stderr, "签发失败：%v\n", err)
			os.Exit(1)
		}
	}

	// 1) 吊销立即生效：先成功 1200 次，吊销后逐次被拒。
	must(r.Issue("api-token", time.Hour))
	allowedBefore := 0
	for i := 0; i < 1200; i++ {
		if r.Check("api-token", 0) {
			allowedBefore++
		}
	}
	r.Revoke("api-token")
	allowedAfter := 0
	for i := 0; i < 1200; i++ {
		if r.Check("api-token", 0) {
			allowedAfter++
		}
	}
	check("吊销立即生效", allowedBefore == 1200 && allowedAfter == 0,
		fmt.Sprintf("吊销前放行 %d/1200，吊销后放行 %d/1200", allowedBefore, allowedAfter))

	// 2) 失效令牌可用次数为 0。
	uses := r.RemainingUses("api-token", 0)
	check("失效令牌可用次数为 0", uses == 0, fmt.Sprintf("RemainingUses=%d", uses))

	// 3) 有效期内登出的会话不能再读数据（300 次尝试）。
	must(r.Issue("session-7", 24*time.Hour))
	readsBefore := 0
	for i := 0; i < 100; i++ {
		if r.Check("session-7", 0) {
			readsBefore++
		}
	}
	r.Logout("session-7")
	readsAfter := 0
	for i := 0; i < 300; i++ {
		if r.Check("session-7", 0) {
			readsAfter++
		}
	}
	check("登出后会话立即失效", readsBefore == 100 && readsAfter == 0,
		fmt.Sprintf("登出前读 %d/100，登出后读 %d/300", readsBefore, readsAfter))

	// 4) 校验耗时 < 0.02ms。
	must(r.Issue("perf", time.Hour))
	const rounds = 1_000_000
	start := time.Now()
	for i := 0; i < rounds; i++ {
		r.Check("perf", 0)
	}
	avg := time.Since(start) / rounds
	check("校验耗时 < 0.02ms", avg < 20*time.Microsecond,
		fmt.Sprintf("平均 %s/次（预算 20µs）", avg))

	// 5) 常驻内存 < 16MB（十万令牌）。
	const cap = 100_000
	for i := 0; i < cap; i++ {
		must(r.Issue(fmt.Sprintf("bulk-%d", i), time.Hour))
	}
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	heapMB := float64(ms.HeapInuse) / (1 << 20)
	check("常驻内存 < 16MB", heapMB < 16,
		fmt.Sprintf("十万令牌 HeapInuse=%.2fMB，总记录=%d", heapMB, r.Len()))

	// 6) 并发一致性：多读者 + 逐张吊销，吊销返回后零放行。
	cr := token.NewRegistry()
	const n = 2000
	for i := 0; i < n; i++ {
		must(cr.Issue(fmt.Sprintf("c-%d", i), time.Hour))
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				close(done)
				return
			default:
				for i := 0; i < n; i++ {
					cr.Check(fmt.Sprintf("c-%d", i), 0)
				}
			}
		}
	}()
	violations := 0
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("c-%d", i)
		cr.Revoke(id)
		if cr.Check(id, 0) { // happens-after 吊销，只许失败
			violations++
		}
	}
	close(stop)
	<-done
	check("并发状态一致 / 边界不退化", violations == 0,
		fmt.Sprintf("%d 张令牌在并发读下逐张吊销，吊销后违规放行 %d 次", n, violations))

	if failed {
		os.Exit(1)
	}
	fmt.Println("\n全部验收项通过")
}
