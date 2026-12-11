//go:build linux

// Command capverify 是一键验收驱动：验证“启动后只保留白名单能力”。
//
// 用法（默认参数即验收口径）：
//
//	capverify --whitelist net_bind_service,net_raw \
//	          --workers 8 --iterations 20000 \
//	          --check-samples 200000 \
//	          --boot-procs 8 --boot-iters 200 \
//	          --out artifacts/cap-report.json
//
// 架构：顶层编排进程本身没有特权，负责在 user+net namespace 里拉起
// 若干**相互独立**的子进程 —— 每个子进程都是一次真实的进程启动，在
// 各自的 userns 里拥有完整特权能力（等价于题面“启动时带 18 项特权
// 能力”），随后各自收敛并上报观测结果。编排进程汇总所有子进程的观测，
// 所以“并发启动”检验的是多个真实进程启动后的能力集是否一致。
//
// 子进程按用途分三种：
//
//	--verify-child     启动服务、写 300 条路由（收敛前后各一次）、
//	                   跑请求负载、测延迟与常驻内存，输出 JSON
//	--boot-child       只做“启动→收敛→服务 N 次”，输出能力快照
//	--empty-whitelist  空白名单边界
//
// 六项检查：
//
//  1. 启动后只保留白名单能力：eff/prm/inh/amb/bnd 均 ⊆ 白名单；
//  2. 多余能力为 0：白名单之外的能力数为 0（含边界集）；
//  3. 能力检查延迟：单次 Check 的 p99 ≤ 10µs（题面 0.01ms）；
//  4. 常驻内存：服务进程 VmHWM ≤ 8MiB（题面 8MB）；
//  5. 并发启动：N 个进程各自启动，观测到的能力集彼此一致；
//  6. 空白名单边界：白名单为空时收敛到零能力而不是“跳过检查”，
//     且 Check 仍能报出违规。
//
// 另附事故复现：收敛前用真实 rtnetlink 在隔离网络命名空间里写 300 条
// 路由（对应“改掉宿主机路由 300 次”），收敛后再试 300 条，应全部被
// 内核以 EPERM 拒绝。
//
// 无法创建 userns 时以退出码 77 报告“环境不支持”并说明原因。
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"gosec/internal/cap"
	"gosec/internal/capconf"
)

const (
	nsChildEnv = "CAPVERIFY_NS_CHILD"
	exitSkip   = 77
)

// 子进程模式。
const (
	modeBootChild   = "boot-child"
	modeEmpty       = "empty-whitelist"
	modeVerifyChild = "verify-child"
)

func main() {
	var (
		whitelist  = flag.String("whitelist", "net_bind_service,net_raw", "启动后保留的能力白名单；空串表示不保留任何能力")
		workers    = flag.Int("workers", 8, "并发请求协程数")
		iterations = flag.Int("iterations", 20000, "每个工作协程处理的请求数")
		checkSamp  = flag.Int("check-samples", 200000, "能力检查延迟采样次数")
		bootProcs  = flag.Int("boot-procs", 8, "并发启动进程数")
		bootIters  = flag.Int("boot-iters", 200, "每个并发启动进程的服务请求数")
		maxRSSMiB  = flag.Float64("max-rss-mib", 8, "常驻内存上限（MiB）")
		maxP99ns   = flag.Int64("max-p99-ns", 10000, "能力检查 p99 上限（ns）")
		out        = flag.String("out", "artifacts/cap-report.json", "验收报告输出路径")
		names      = flag.Bool("names", false, "打印能力编号表后退出")

		bootChild   = flag.Bool(modeBootChild, false, "内部使用：完成一次启动并输出能力快照")
		emptyMode   = flag.Bool(modeEmpty, false, "内部使用：空白名单边界验证")
		verifyChild = flag.Bool(modeVerifyChild, false, "内部使用：服务进程测量")
	)
	flag.Parse()

	if *names {
		for i, n := range cap.KnownNames() {
			fmt.Printf("%2d %s\n", i, n)
		}
		return
	}

	switch {
	case *bootChild:
		os.Exit(runBootChild(*whitelist, *bootIters))
	case *emptyMode:
		os.Exit(runEmptyWhitelist())
	case *verifyChild:
		os.Exit(runVerifyChild(Options{
			Whitelist:   *whitelist,
			Workers:     *workers,
			Iterations:  *iterations,
			CheckSample: *checkSamp,
		}))
	}

	os.Exit(orchestrate(Options{
		Whitelist:   *whitelist,
		Workers:     *workers,
		Iterations:  *iterations,
		CheckSample: *checkSamp,
		BootProcs:   *bootProcs,
		BootIters:   *bootIters,
		MaxRSSMiB:   *maxRSSMiB,
		MaxP99Ns:    *maxP99ns,
		Out:         *out,
	}))
}

// Options 是驱动参数。
type Options struct {
	Whitelist   string
	Workers     int
	Iterations  int
	CheckSample int
	BootProcs   int
	BootIters   int
	MaxRSSMiB   float64
	MaxP99Ns    int64
	Out         string
}

// nsProcAttr 返回创建 userns+netns 的 SysProcAttr。HostID 是父命名空间
// 中要映射为容器 root 的 uid/gid：顶层进程用 os.Getuid()（宿主用户）。
func nsProcAttr(uidHost, gidHost int) *syscallSysProcAttr {
	return &syscallSysProcAttr{
		Cloneflags: cloneNewUser | cloneNewNet,
		UidMappings: []sysProcIDMap{{
			ContainerID: 0, HostID: uidHost, Size: 1,
		}},
		GidMappings: []sysProcIDMap{{
			ContainerID: 0, HostID: gidHost, Size: 1,
		}},
		GidMappingsEnableSetgroups: false,
	}
}

// ---- 编排进程 ----

func orchestrate(o Options) int {
	if _, err := cap.Parse(o.Whitelist); err != nil {
		fmt.Fprintf(os.Stderr, "白名单非法：%v\n", err)
		return 2
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "找不到可执行文件：%v\n", err)
		return 1
	}

	rep := &Report{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		GoVersion:   runtime.Version(),
		CPUs:        runtime.NumCPU(),
		Kernel:      kernelRelease(),
		Whitelist:   o.Whitelist,
		LastCap:     capconf.KernelLastCap(),
		Namespace:   "CLONE_NEWUSER|CLONE_NEWNET",
	}

	// 1) 服务进程：完整测量（收敛、路由利用、负载、延迟、内存）。
	verifyChild, err := runChild(exe, []string{
		"--" + modeVerifyChild,
		"--whitelist", o.Whitelist,
		"--workers", strconv.Itoa(o.Workers),
		"--iterations", strconv.Itoa(o.Iterations),
		"--check-samples", strconv.Itoa(o.CheckSample),
	})
	if err != nil {
		var ee *exec.ExitError
		if errors.Is(err, errNamespace) || errors.As(err, &ee) && ee.ExitCode() == exitSkip {
			fmt.Fprintf(os.Stderr, "无法创建 user+net namespace：需要允许 unprivileged_userns_clone 的环境。\n")
			return exitSkip
		}
		fmt.Fprintf(os.Stderr, "服务进程失败：%v\n", err)
		return 1
	}
	if err := json.Unmarshal(verifyChild, &rep.Service); err != nil {
		fmt.Fprintf(os.Stderr, "解析服务进程输出失败：%v\n", err)
		return 1
	}

	// 2) 并发启动：N 个子进程同时启动（不是顺序），各自独立收敛。
	rep.Concurrency = measureConcurrentBoot(exe, o)

	// 3) 空白名单边界。
	rep.Empty = measureEmpty(exe)

	rep.Before = rep.Service.Before
	rep.After = rep.Service.After
	rep.Excess = rep.Service.Excess
	rep.BoundingExcess = rep.Service.BoundingExcess
	rep.Latency = rep.Service.Latency
	rep.Latency.LimitNs = o.MaxP99Ns
	rep.Memory = rep.Service.Memory
	rep.Memory.LimitMiB = o.MaxRSSMiB
	rep.Incident = rep.Service.Incident

	rep.Checks = []Check{
		{
			ID:    "whitelist-only",
			Title: "启动后只保留白名单能力",
			Pass:  rep.After.subsetOf(o.Whitelist),
			Detail: fmt.Sprintf("eff=%s prm=%s inh=%s amb=%s bnd=%s allow=%q",
				rep.After.Effective, rep.After.Permitted, rep.After.Inheritable,
				rep.After.Ambient, rep.After.Bounding, o.Whitelist),
		},
		{
			ID:    "excess-zero",
			Title: "多余能力为 0",
			Pass:  rep.Excess == 0 && rep.BoundingExcess == 0,
			Detail: fmt.Sprintf("excess=%d boundingExcess=%d；收敛前持有 %d 项（net_admin=%v sys_time=%v）",
				rep.Excess, rep.BoundingExcess, rep.Before.Retained,
				rep.Incident.HasNetAdmin, rep.Incident.HasSysTime),
		},
		{
			ID:    "check-latency",
			Title: "能力检查 p99 ≤ 0.01ms",
			Pass:  rep.Latency.P99Ns > 0 && rep.Latency.P99Ns <= o.MaxP99Ns,
			Detail: fmt.Sprintf("p50=%dns p99=%dns mean=%.0fns max=%dns 上限=%dns（%d 次采样）",
				rep.Latency.P50Ns, rep.Latency.P99Ns, rep.Latency.MeanNs,
				rep.Latency.MaxNs, o.MaxP99Ns, rep.Latency.Samples),
		},
		{
			ID:    "rss",
			Title: "常驻内存 ≤ 8MiB",
			Pass:  rep.Memory.MiB > 0 && rep.Memory.MiB <= o.MaxRSSMiB,
			Detail: fmt.Sprintf("服务进程 VmHWM=%.2fMiB VmRSS=%.2fMiB 上限=%.1fMiB",
				rep.Memory.MiB, float64(rep.Memory.VmRSSKiB)/1024, o.MaxRSSMiB),
		},
		{
			ID:    "concurrent-boot",
			Title: "并发启动观测到的能力集一致",
			Pass:  rep.Concurrency.Passes(o),
			Detail: fmt.Sprintf("同时启动 %d/%d 个进程，观测到 %d 种能力集，请求拒绝 %d",
				rep.Concurrency.Launched, o.BootProcs, rep.Concurrency.Distinct, rep.Concurrency.Rejected),
		},
		{
			ID:    "empty-whitelist",
			Title: "白名单为空不退化",
			Pass:  rep.Empty.NotNoOp,
			Detail: fmt.Sprintf("收敛前 %d 项 → 收敛后 %d 项，bnd=%q；Check(0) 收敛前报出 %q、收敛后 %q",
				rep.Empty.BeforeRetained, rep.Empty.Retained, rep.Empty.Bounding,
				rep.Empty.CheckExcess, rep.Empty.CheckAfter),
		},
		{
			ID:    "incident-route-blocked",
			Title: "事故利用路径被阻断（附加证据）",
			Pass:  rep.Incident.RoutesBefore > 0 && rep.Incident.RoutesAfter == 0,
			Detail: fmt.Sprintf("隔离 netns 内：收敛前写路由 %d/300 成功，收敛后 %d/300 成功、%d 次被内核拒绝",
				rep.Incident.RoutesBefore, rep.Incident.RoutesAfter, rep.Incident.RoutesAfterDenied),
		},
	}

	rep.Pass = true
	for _, c := range rep.Checks {
		if !c.Pass {
			rep.Pass = false
		}
	}

	printReport(rep)
	if err := writeReport(o.Out, rep); err != nil {
		fmt.Fprintf(os.Stderr, "写报告失败：%v\n", err)
		return 1
	}
	if !rep.Pass {
		return 1
	}
	return 0
}

// errNamespace 表示环境不支持创建命名空间。
var errNamespace = errors.New("namespace unavailable")

// runChild 在 userns+netns 中运行一个子进程并返回其 stdout。
func runChild(exe string, args []string) ([]byte, error) {
	cmd := exec.Command(exe, args...)
	cmd.Env = os.Environ()
	cmd.SysProcAttr = nsProcAttr(os.Getuid(), os.Getgid())
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == exitSkip {
			return nil, errNamespace
		}
		return nil, err
	}
	return out, nil
}

// measureConcurrentBoot 同时启动 N 个各自带独立 userns 的子进程。它们
// 互不共享能力集，因此比较的是“每个进程启动后观测到的能力集是否
// 完全一致”，并且每个进程内部都执行了 bootIters 次能力校验。
func measureConcurrentBoot(exe string, o Options) Concurrency {
	c := Concurrency{Procs: o.BootProcs, ChecksPerProc: o.BootIters}
	type outcome struct {
		res bootChildResult
		err error
	}
	results := make([]outcome, o.BootProcs)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < o.BootProcs; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start // 所有子进程同时起步
			b, err := runChild(exe, []string{
				"--" + modeBootChild,
				"--whitelist", o.Whitelist,
				"--boot-iters", strconv.Itoa(o.BootIters),
			})
			var r bootChildResult
			if err == nil {
				err = json.Unmarshal(b, &r)
			}
			results[i] = outcome{res: r, err: err}
		}(i)
	}
	close(start)
	wg.Wait()

	for _, out := range results {
		if out.err != nil || !out.res.OK {
			continue
		}
		c.Launched++
		c.Snapshots = append(c.Snapshots, out.res.Snapshot)
		c.Rejected += out.res.Rejects
	}
	seen := map[string]struct{}{}
	for _, s := range c.Snapshots {
		seen[s] = struct{}{}
	}
	c.Distinct = len(seen)
	c.Consistent = c.Launched == o.BootProcs && c.Distinct == 1
	return c
}

// Passes 判断并发启动检查是否通过（方法形式只是为了让检查表读起来紧凑）。
func (c Concurrency) Passes(o Options) bool {
	return c.Launched == o.BootProcs && c.Consistent && c.Distinct == 1
}

// measureEmpty 在独立 userns 子进程中验证空白名单。
func measureEmpty(exe string) EmptyResult {
	var e EmptyResult
	b, err := runChild(exe, []string{"--" + modeEmpty})
	if err != nil {
		return e
	}
	if err := json.Unmarshal(b, &e); err != nil {
		return e
	}
	return e
}

func kernelRelease() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

func printReport(rep *Report) {
	fmt.Printf("== 能力白名单验收 ==\n")
	fmt.Printf("内核 %s，CPU %d，命名空间 %s\n", rep.Kernel, rep.CPUs, rep.Namespace)
	fmt.Printf("白名单：%q\n", rep.Whitelist)
	fmt.Printf("收敛前：%s（%d 项）\n", rep.Before.Effective, rep.Before.Retained)
	fmt.Printf("收敛后：eff=%s prm=%s inh=%s amb=%s\n",
		rep.After.Effective, rep.After.Permitted, rep.After.Inheritable, rep.After.Ambient)
	fmt.Printf("边界集：%s（no_new_privs=%v）\n", rep.After.Bounding, rep.After.NoNewPrivs)
	fmt.Printf("服务：请求 %d，校验 %d，通过 %d，拒绝 %d\n",
		rep.Service.Requests, rep.Service.Checks, rep.Service.Passed, rep.Service.Rejected)
	fmt.Printf("检查延迟：p50=%dns p99=%dns mean=%.0fns max=%dns\n",
		rep.Latency.P50Ns, rep.Latency.P99Ns, rep.Latency.MeanNs, rep.Latency.MaxNs)
	fmt.Printf("常驻内存：VmHWM=%.2fMiB VmRSS=%.2fMiB\n",
		rep.Memory.MiB, float64(rep.Memory.VmRSSKiB)/1024)
	fmt.Printf("并发启动：%d/%d 进程，%d 种能力集\n",
		rep.Concurrency.Launched, rep.Concurrency.Procs, rep.Concurrency.Distinct)
	fmt.Printf("事故复现：收敛前写路由 %d/300，收敛后 %d/300（拒绝 %d）\n",
		rep.Incident.RoutesBefore, rep.Incident.RoutesAfter, rep.Incident.RoutesAfterDenied)
	fmt.Println()
	for _, c := range rep.Checks {
		status := "PASS"
		if !c.Pass {
			status = "FAIL"
		}
		fmt.Printf("[%s] %-24s %s：%s\n", status, c.ID, c.Title, c.Detail)
	}
	fmt.Println()
	if rep.Pass {
		fmt.Println("RESULT: 全部通过")
	} else {
		fmt.Println("RESULT: 存在失败项")
	}
}

func writeReport(path string, rep *Report) error {
	if path == "" {
		return nil
	}
	if i := strings.LastIndexByte(path, '/'); i > 0 {
		_ = os.MkdirAll(path[:i], 0o755)
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o644)
}
