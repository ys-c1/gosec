// seccompd 演示参数级系统调用过滤：事故复现、参数规则、性能与内存预算。
// 运行：go run ./cmd/seccompd   （退出码 0 表示全部验收项通过）
package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"gosec/internal/seccomp"
)

const (
	msRDONLY  uint64 = 1 << 0
	msNOSUID  uint64 = 1 << 1
	msNODEV   uint64 = 1 << 2
	msNOEXEC  uint64 = 1 << 3
	msREMOUNT uint64 = 1 << 5
	msBIND    uint64 = 1 << 12
	msMOVE    uint64 = 1 << 13

	forbidden = msBIND | msREMOUNT | msMOVE
	fsExt4    = 1
	fsNfs     = 3
	maxTarget = 4096
)

func mountArgs(target, fstype, flags uint64) []uint64 {
	return []uint64{target, 0, fstype, flags, 0}
}

func containerPolicy() *seccomp.Policy {
	p, err := seccomp.Compile([]seccomp.Rule{
		{Call: "mount", Allow: false, Args: []seccomp.ArgMatch{
			{Index: 3, Op: seccomp.OpAnyBits, Value: forbidden},
		}},
		{Call: "mount", Allow: true, Args: []seccomp.ArgMatch{
			{Index: 0, Op: seccomp.OpLe, Value: maxTarget},
			{Index: 2, Op: seccomp.OpEq, Value: fsExt4},
			{Index: 3, Op: seccomp.OpNoBits, Value: forbidden},
		}},
		{Call: "read", Allow: true},
	})
	if err != nil {
		panic(err)
	}
	return p
}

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

	e := seccomp.NewEnforcer(containerPolicy())

	// 1) 事故复现：1200 次越权挂载（bind/remount/move、非法文件系统、越界目标）。
	allowed, denied := 0, 0
	for i := 0; i < 1200; i++ {
		var args []uint64
		switch i % 3 {
		case 0:
			args = mountArgs(100, fsExt4, msBIND|msRDONLY)
		case 1:
			args = mountArgs(100, fsNfs, msRDONLY)
		default:
			args = mountArgs(maxTarget+uint64(1+i%100), fsExt4, msNOSUID)
		}
		if err := e.Check("mount", args); err == nil {
			allowed++
		} else {
			if !errors.Is(err, seccomp.ErrDenied) {
				fmt.Fprintf(os.Stderr, "非预期错误: %v\n", err)
				os.Exit(1)
			}
			denied++
		}
	}
	check("越权挂载为 0", allowed == 0 && denied == 1200,
		fmt.Sprintf("1200 次越权尝试全部拒绝（拒绝 %d / 放行 %d）", denied, allowed))

	// 2) 参数级规则生效：同一调用名按参数分流。
	legit := e.Check("mount", mountArgs(maxTarget, fsExt4, msRDONLY|msNOSUID|msNODEV|msNOEXEC)) == nil
	badFS := e.Check("mount", mountArgs(100, fsNfs, 0)) != nil
	boundary := e.Check("mount", mountArgs(maxTarget+1, fsExt4, 0)) != nil &&
		e.Check("mount", mountArgs(maxTarget, fsExt4, 0)) == nil
	check("参数级规则生效", legit && badFS && boundary,
		fmt.Sprintf("合法ext4放行=%v 非法fs拒绝=%v 目标边界(<=%d)生效=%v", legit, badFS, maxTarget, boundary))

	// 3) 未命中规则这一边界：未知名调用与参数不命中都落回默认拒绝。
	unknown := e.Evaluate("frobnicate", nil)
	argMiss := e.Evaluate("mount", mountArgs(100, fsNfs, 0))
	check("未命中规则不退化",
		!unknown.Allow && !unknown.Matched && !argMiss.Allow && !argMiss.Matched &&
			unknown.Errno == seccomp.ErrnoPermission,
		fmt.Sprintf("未知名调用/参数不命中均默认拒绝，Errno=%d", seccomp.ErrnoPermission))

	// 4) 判定耗时 < 0.02ms。
	p := containerPolicy()
	probes := [][]uint64{
		mountArgs(100, fsExt4, msRDONLY), // 命中放行
		mountArgs(100, fsExt4, msBIND),   // 命中拒绝
		mountArgs(100, fsNfs, 0),         // 参数不命中
	}
	const rounds = 2_000_000
	start := time.Now()
	var sink bool
	for i := 0; i < rounds; i++ {
		sink, _ = p.Decide("mount", probes[i%len(probes)])
	}
	avg := time.Since(start) / rounds
	_ = sink
	check("判定耗时 < 0.02ms", avg < 20*time.Microsecond,
		fmt.Sprintf("平均 %s/次（预算 20µs）", avg))

	// 5) 常驻内存 < 16MB（1 万条参数规则）。
	var rules []seccomp.Rule
	for c := 0; c < 500; c++ {
		call := fmt.Sprintf("sys_%d", c)
		for j := 0; j < 20; j++ {
			rules = append(rules, seccomp.Rule{Call: call, Allow: true, Args: []seccomp.ArgMatch{
				{Index: 0, Op: seccomp.OpEq, Value: uint64(j)},
				{Index: 1, Op: seccomp.OpLe, Value: uint64(j * 10)},
				{Index: 2, Op: seccomp.OpHasBits, Value: 1},
			}})
		}
	}
	big, err := seccomp.Compile(rules)
	if err != nil {
		fmt.Fprintf(os.Stderr, "编译失败：%v\n", err)
		os.Exit(1)
	}
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	heapMB := float64(ms.HeapInuse) / (1 << 20)
	retMB := float64(big.RetainedBytes()) / (1 << 20)
	check("常驻内存 < 16MB", big.RetainedBytes() < 16<<20 && heapMB < 16,
		fmt.Sprintf("1 万条规则 Policy=%.2fMB，进程 HeapInuse=%.2fMB", retMB, heapMB))

	// 6) 并发一致性：多读者与热更新同时进行。判定要么来自旧策略、要么来自
	// 新策略，不允许出现两套规则各看一半的撕裂结论；Replace 返回之后，
	// 所有后续判定必须立刻是完整的新策略。
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var torn atomic.Uint64
	for g := 0; g < runtime.GOMAXPROCS(0)*2; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				// mount(100,ext4,bind)：容器策略拒绝；big 无此规则也默认拒绝，
				// 两版结论相同，任何放行都是撕裂。
				if e.Decide("mount", mountArgs(100, fsExt4, msBIND)) {
					torn.Add(1)
				}
				// read：容器策略放行；big 未定义则默认拒绝 —— 两种结论都合法，
				// 只看调用本身是否稳定返回、不发生 panic 或半规则判定。
				_ = e.Decide("read", nil)
			}
		}()
	}
	for i := 0; i < 50000; i++ {
		e.Replace(big)
		e.Replace(containerPolicy())
		// Replace 返回后的下一次判定必须已是完整新策略。
		if e.Decide("mount", mountArgs(100, fsExt4, msBIND)) {
			torn.Add(1)
		}
		// containerPolicy 放行 read；Replace 已返回，必须立刻看到新结论。
		if !e.Decide("read", nil) {
			torn.Add(1)
		}
	}
	close(stop)
	wg.Wait()
	violationsDuringReplace := torn.Load()

	// 并发 Check 计数：放行/拒绝次数应与投入一致。
	var wg2 sync.WaitGroup
	const perG = 5000
	gens := runtime.GOMAXPROCS(0)
	beforeAllowed, beforeDenied := e.Allowed(), e.Denied()
	for g := 0; g < gens; g++ {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			for i := 0; i < perG; i++ {
				_ = e.Check("mount", mountArgs(100, fsExt4, msRDONLY))
				_ = e.Check("mount", mountArgs(100, fsExt4, msBIND))
			}
		}()
	}
	wg2.Wait()
	gotAllowed := e.Allowed() - beforeAllowed
	gotDenied := e.Denied() - beforeDenied
	want := uint64(gens * perG)
	check("并发判定一致", violationsDuringReplace == 0 && gotAllowed == want && gotDenied == want,
		fmt.Sprintf("热更新期间撕裂判定 %d 次；并发 Check 放行 %d/%d 拒绝 %d/%d",
			violationsDuringReplace, gotAllowed, want, gotDenied, want))

	if failed {
		os.Exit(1)
	}
	fmt.Println("\n全部验收项通过")
}
