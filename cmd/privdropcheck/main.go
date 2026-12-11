// Command privdropcheck 是 internal/privdrop 的验收量化门禁：
// 逐条执行题面六项验收口径与 300 次越权读事故复现，打印人类可读表格，
// 并把机器可读结果写入 reports/privdrop/accept.json 与 summary.json。
//
// 退出码即结论：全部门禁 pass 时为 0，任一失败为 1。
//
//	go run ./cmd/privdropcheck                 # 全量门禁
//	go run ./cmd/privdropcheck --resident-probe # 最小常驻内存探针（重入）
//	go run ./cmd/privdropcheck --real-probe     # 真实 syscall 降权探针（重入）
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosec/internal/privdrop"
)

const (
	limitDropLatency = time.Millisecond // 降权耗时 ≤ 1ms
	limitMemoryBytes = int64(8 << 20)   // 常驻内存 ≤ 8 MiB
)

// sink 防止计时/探针循环被优化掉（包级变量写入不会被消除）。
var (
	gateSink   *privdrop.Result
	gateVerify privdrop.Verification
	gateReport privdrop.ReadReport
)

// Gate 是单条验收门禁结果。
type Gate struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Criterion string         `json:"criterion"`
	Pass      bool           `json:"pass"`
	Threshold string         `json:"threshold"`
	Measured  string         `json:"measured"`
	Metrics   map[string]any `json:"metrics,omitempty"`
	Detail    string         `json:"detail,omitempty"`
}

// Report 是 accept.json / summary.json 的完整结构。
type Report struct {
	Tool        string `json:"tool"`
	GeneratedAt string `json:"generated_at"`
	GoVersion   string `json:"go_version"`
	GOOS        string `json:"goos"`
	GOARCH      string `json:"goarch"`
	OverallPass bool   `json:"overall_pass"`
	GateCount   int    `json:"gate_count"`
	PassCount   int    `json:"pass_count"`
	Gates       []Gate `json:"gates"`
}

func main() {
	outDir := flag.String("out", "reports/privdrop", "报告输出目录")
	residentProbe := flag.Bool("resident-probe", false, "运行最小常驻内存探针（由内存门禁重入调用）")
	realProbe := flag.Bool("real-probe", false, "运行真实 syscall 降权探针（由真实链路门禁重入调用）")
	flag.Parse()

	if *residentProbe {
		os.Exit(runResidentProbe())
	}
	if *realProbe {
		raw, err := privdrop.RealProbeJSON()
		if err != nil {
			fmt.Fprintln(os.Stderr, "real probe:", err)
			os.Exit(2)
		}
		os.Stdout.Write(raw)
		fmt.Println()
		var rep privdrop.RealReport
		if err := json.Unmarshal(raw, &rep); err != nil || !rep.Pass {
			os.Exit(1)
		}
		return
	}

	gates := []Gate{
		gateOrderCorrect(),
		gateResidualZero(),
		gateIncident300(),
		gateDropLatency(),
		gateResidentMemory(),
		gateConcurrentConsistency(),
		gateHalfBoundary(),
		gateRealSyscallPath(),
	}

	passCount := 0
	for _, g := range gates {
		if g.Pass {
			passCount++
		}
	}
	overall := passCount == len(gates)
	rep := Report{
		Tool:        "gosec-cmd/privdropcheck",
		GeneratedAt: time.Now().Format(time.RFC3339),
		GoVersion:   runtime.Version(),
		GOOS:        runtime.GOOS,
		GOARCH:      runtime.GOARCH,
		OverallPass: overall,
		GateCount:   len(gates),
		PassCount:   passCount,
		Gates:       gates,
	}

	printTable(gates)
	if err := writeReports(*outDir, rep); err != nil {
		fmt.Fprintf(os.Stderr, "写入报告失败: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("\n报告已写入 %s/accept.json 与 %s/summary.json\n", *outDir, *outDir)
	fmt.Printf("总门禁 %d/%d 通过，overall_pass=%v\n", passCount, len(gates), overall)
	if !overall {
		os.Exit(1)
	}
}

func printTable(gates []Gate) {
	fmt.Println("privdrop 降权验收量化门禁")
	fmt.Println("==========================")
	for _, g := range gates {
		mark := "PASS"
		if !g.Pass {
			mark = "FAIL"
		}
		fmt.Printf("[%s] %-22s 门槛=%-26s 实测=%s\n", mark, g.ID, g.Threshold, g.Measured)
		if g.Detail != "" && !g.Pass {
			fmt.Printf("       详情: %s\n", g.Detail)
		}
	}
}

func writeReports(dir string, rep Report) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	accept, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(dir+"/accept.json", append(accept, '\n'), 0o644); err != nil {
		return err
	}
	type gateSummary struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Pass     bool   `json:"pass"`
		Measured string `json:"measured"`
	}
	sum := struct {
		Tool        string        `json:"tool"`
		GeneratedAt string        `json:"generated_at"`
		GoVersion   string        `json:"go_version"`
		OverallPass bool          `json:"overall_pass"`
		GateCount   int           `json:"gate_count"`
		PassCount   int           `json:"pass_count"`
		Gates       []gateSummary `json:"gates"`
	}{
		Tool: rep.Tool, GeneratedAt: rep.GeneratedAt, GoVersion: rep.GoVersion,
		OverallPass: rep.OverallPass, GateCount: rep.GateCount, PassCount: rep.PassCount,
	}
	for _, g := range rep.Gates {
		sum.Gates = append(sum.Gates, gateSummary{ID: g.ID, Name: g.Name, Pass: g.Pass, Measured: g.Measured})
	}
	summary, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(dir+"/summary.json", append(summary, '\n'), 0o644)
}

// gateOrderCorrect：规范顺序与关键不变量的全排列裁决。
func gateOrderCorrect() Gate {
	g := Gate{
		ID:        "order_correct",
		Name:      "降权顺序先组后用户",
		Criterion: "所有改组步骤必须先于 setuid；规范序列 setgroups→setgid→setuid",
		Threshold: "正确序列 100% 通过；颠倒/缺步 100% 拒绝",
	}
	var problems []string
	if !privdrop.SameOrder(privdrop.CanonicalOrder(), []string{"setgroups", "setgid", "setuid"}) {
		problems = append(problems, "CanonicalOrder 不是 setgroups→setgid→setuid")
	}
	cases := []struct {
		steps []string
		want  bool
	}{
		{[]string{"setgroups", "setgid", "setuid"}, true},
		{[]string{"setgroups", "setuid"}, true},
		{[]string{"setgid", "setuid"}, true},
		{[]string{"setgid", "setgroups", "setuid"}, true},
		{[]string{"setuid", "setgroups", "setgid"}, false},
		{[]string{"setuid", "setgroups"}, false},
		{[]string{"setuid"}, false},
		{[]string{"setgroups", "setgid"}, false},
		{[]string{"setgroups", "setuid", "setgid"}, false},
		{nil, false},
	}
	rejected, accepted := 0, 0
	for _, tc := range cases {
		got := privdrop.OrderCorrect(tc.steps)
		if got == tc.want {
			if tc.want {
				accepted++
			} else {
				rejected++
			}
		} else {
			problems = append(problems, fmt.Sprintf("OrderCorrect(%v)=%v want %v", tc.steps, got, tc.want))
		}
	}
	// 骨架契约。
	if !privdrop.Ordered([]string{"setgroups", "setuid"}) {
		problems = append(problems, "骨架 Ordered 先组后用户应 true")
	}
	if privdrop.Ordered([]string{"setuid", "setgroups"}) {
		problems = append(problems, "骨架 Ordered 顺序颠倒应 false")
	}
	// 真实 Drop 的执行记录顺序。
	c := privdrop.InitialRootCreds()
	res, err := privdrop.Drop(c, privdrop.AppTarget())
	if err != nil || !res.OK || !privdrop.SameOrder(res.Order, privdrop.CanonicalOrder()) {
		problems = append(problems, fmt.Sprintf("Drop 执行顺序/成功性异常: err=%v res=%+v", err, res))
	}
	g.Pass = len(problems) == 0
	g.Measured = fmt.Sprintf("合法序列 %d 组通过、非法序列 %d 组拒绝；Drop 实跑顺序=%v", accepted, rejected, res.Order)
	g.Metrics = map[string]any{"accepted_cases": accepted, "rejected_cases": rejected}
	if !g.Pass {
		g.Detail = joinProblems(problems)
	}
	return g
}

// gateResidualZero：修复后独立复核残留特权为 0、目标一致、无法夺回 root。
func gateResidualZero() Gate {
	g := Gate{
		ID:        "residual_zero",
		Name:      "残留特权为 0",
		Criterion: "正确降权后 UID/GID/辅助组/能力与目标完全一致，残留列表为空",
		Threshold: "ResidualCount == 0；Verify.OK == true；CanRegainRoot == false",
	}
	inc := privdrop.RunIncident()
	fix := inc.Fixed
	var problems []string
	if fix.Verification.ResidualCount != 0 {
		problems = append(problems, fmt.Sprintf("修复侧残留 %d 项: %+v", fix.Verification.ResidualCount, fix.Verification.Residual))
	}
	if !fix.Verification.OK || !fix.Verification.MatchesTarget || fix.Verification.CanRegainRoot {
		problems = append(problems, fmt.Sprintf("修复侧复核未通过: %+v", fix.Verification))
	}
	if !fix.Result.OK {
		problems = append(problems, "修复侧执行结果非 OK")
	}
	// 旧链路必须能被同一核算器检出 3 项残留，证明核算不是“永远为 0”。
	if inc.Legacy.Verification.ResidualCount != 3 || inc.Legacy.Verification.OK {
		problems = append(problems, fmt.Sprintf("旧链路残留核算异常: count=%d ok=%v",
			inc.Legacy.Verification.ResidualCount, inc.Legacy.Verification.OK))
	}
	g.Pass = len(problems) == 0
	g.Measured = fmt.Sprintf("修复侧残留=0（uid=%d gid=%d groups=%v caps=%d）；旧链路残留=%d 被检出",
		fix.Result.Final.UID, fix.Result.Final.GID, fix.Result.Final.Groups, len(fix.Result.Final.Caps),
		inc.Legacy.Verification.ResidualCount)
	g.Metrics = map[string]any{
		"fixed_residual":        fix.Verification.ResidualCount,
		"fixed_matches_target":  fix.Verification.MatchesTarget,
		"fixed_can_regain_root": fix.Verification.CanRegainRoot,
		"legacy_residual":       inc.Legacy.Verification.ResidualCount,
	}
	if !g.Pass {
		g.Detail = joinProblems(problems)
	}
	return g
}

// gateIncident300：同一事故模型对照旧顺序与修复顺序的 300 次读。
func gateIncident300() Gate {
	g := Gate{
		ID:        "incident_300_reads",
		Name:      "300 次越权读事故",
		Criterion: "旧顺序复现 300 次越权读；修复顺序越权读 0、300 次全拒绝",
		Threshold: "legacy unauthorized=300；fixed unauthorized=0/denied=300",
	}
	inc := privdrop.RunIncident()
	leg, fix := inc.Legacy.Reads, inc.Fixed.Reads
	legRes := inc.Legacy.Verification.ResidualCount
	ok := leg.Allowed == 300 && leg.Unauthorized == 300 && leg.Denied == 0 && legRes == 3 &&
		fix.Allowed == 0 && fix.Unauthorized == 0 && fix.Denied == 300
	// 旧链路被吞的两个 EPERM 必须留痕。
	epermSteps := 0
	for _, s := range inc.Legacy.Result.Steps {
		if !s.OK && strings.Contains(s.Err, "EPERM") {
			epermSteps++
		}
	}
	if epermSteps != 2 {
		ok = false
	}
	g.Pass = ok
	g.Measured = fmt.Sprintf("旧链路: 放行 %d、越权 %d、拒绝 %d、残留 %d、EPERM 步骤 %d；修复: 放行 %d、越权 %d、拒绝 %d",
		leg.Allowed, leg.Unauthorized, leg.Denied, legRes, epermSteps, fix.Allowed, fix.Unauthorized, fix.Denied)
	g.Metrics = map[string]any{
		"legacy_allowed":      leg.Allowed,
		"legacy_unauthorized": leg.Unauthorized,
		"legacy_denied":       leg.Denied,
		"legacy_residual":     legRes,
		"legacy_eperm_steps":  epermSteps,
		"fixed_allowed":       fix.Allowed,
		"fixed_unauthorized":  fix.Unauthorized,
		"fixed_denied":        fix.Denied,
	}
	if !g.Pass {
		g.Detail = fmt.Sprintf("legacy=%+v fixed=%+v eperm=%d", leg, fix, epermSteps)
	}
	return g
}

// gateDropLatency：端到端 Drop（含初始凭据构造）批量分位 p95 ≤ 1ms。
func gateDropLatency() Gate {
	g := Gate{
		ID:        "drop_latency_1ms",
		Name:      "降权耗时 ≤ 1ms",
		Criterion: "规范 Drop 端到端单次 p95 ≤ 1ms；半降路径同量级",
		Threshold: "p95 <= 1,000,000 ns",
	}
	for i := 0; i < 2000; i++ { // 预热
		c := privdrop.InitialRootCreds()
		r, _ := privdrop.Drop(c, privdrop.AppTarget())
		gateSink = r
	}
	const rounds, batch = 1001, 200
	samples := make([]float64, 0, rounds)
	for r := 0; r < rounds; r++ {
		start := time.Now()
		for i := 0; i < batch; i++ {
			c := privdrop.InitialRootCreds()
			res, err := privdrop.Drop(c, privdrop.AppTarget())
			if err != nil {
				g.Pass, g.Detail = false, err.Error()
				return g
			}
			gateSink = res
		}
		samples = append(samples, float64(time.Since(start).Nanoseconds())/float64(batch))
	}
	median, p95, p99, best := quantiles(samples)

	halfSamples := make([]float64, 0, 501)
	for r := 0; r < 501; r++ {
		start := time.Now()
		for i := 0; i < 100; i++ {
			res, _, _, _, _ := privdrop.HalfDrop(32)
			gateSink = res
		}
		halfSamples = append(halfSamples, float64(time.Since(start).Nanoseconds())/100)
	}
	_, halfP95, _, _ := quantiles(halfSamples)

	limitNS := float64(limitDropLatency.Nanoseconds())
	g.Pass = p95 <= limitNS && halfP95 <= limitNS
	g.Measured = fmt.Sprintf("Drop median %.0fns p95 %.0fns p99 %.0fns best %.0fns；HalfDrop32 p95 %.0fns（门槛 1,000,000ns，余量 %.0f 倍）",
		median, p95, p99, best, halfP95, limitNS/p95)
	g.Metrics = map[string]any{
		"drop_median_ns": round1(median), "drop_p95_ns": round1(p95),
		"drop_p99_ns": round1(p99), "drop_best_ns": round1(best),
		"half_p95_ns": round1(halfP95), "threshold_ns": limitDropLatency.Nanoseconds(),
		"rounds": rounds, "batch": batch,
	}
	return g
}

// residentProbeResult 是 --resident-probe 子进程的 JSON 口径。
type residentProbeResult struct {
	Mode       string `json:"mode"`
	Loops      int    `json:"loops"`
	VmRSSKB    int64  `json:"vmrss_kb"`
	VmHWMKB    int64  `json:"vmhwm_kb"`
	VmRSSBytes int64  `json:"vmrss_bytes"`
	VmHWMBytes int64  `json:"vmhwm_bytes"`
	HeapAlloc  uint64 `json:"heapalloc_bytes"`
	LimitBytes int64  `json:"limit_bytes"`
	Pass       bool   `json:"pass"`
}

// runResidentProbe 在独立最小进程里跑降权组件热循环，GC 后读取自身
// VmRSS/VmHWM 输出一行 JSON。这是 8MB“常驻内存”的进程级裁决对象。
func runResidentProbe() int {
	files := privdrop.IncidentFiles()
	policy := privdrop.IncidentPolicy()
	target := privdrop.AppTarget()
	fixed := privdrop.InitialRootCreds()
	if _, err := privdrop.Drop(fixed, target); err != nil {
		fmt.Fprintln(os.Stderr, "probe drop:", err)
		return 2
	}
	k := privdrop.NewKernel()
	// 复核热循环（正确降权身份的 Residual 为空；该路径已做到 0 堆分配，
	// 只写包级 sink 防优化）。
	const verifyLoops = 100000
	for i := 0; i < verifyLoops; i++ {
		gateVerify = privdrop.Verify(*fixed, target, policy, k)
	}
	// 300 文件读裁决热循环（热路径 0 分配）。
	const readRounds = 3000
	for i := 0; i < readRounds; i++ {
		gateReport = privdrop.SimulateReads(*fixed, files, policy, target, false)
	}
	// 完整降权循环只做小规模代表量：降权延迟由 latency 门禁做万次级分位，
	// 探针的职责是测量最小常驻进程 footprint，避免分配 churn 抬高 VmHWM。
	const dropLoops = 300
	var sinkRes *privdrop.Result
	for i := 0; i < dropLoops; i++ {
		c := privdrop.InitialRootCreds()
		sinkRes, _ = privdrop.Drop(c, target)
	}
	gateSink = sinkRes
	_ = gateVerify.ResidualCount
	_ = gateReport.Total
	runtime.GC()
	debug.FreeOSMemory()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	hwKB := readStatusKB("VmHWM:")
	rssKB := readStatusKB("VmRSS:")
	res := residentProbeResult{
		Mode:       "resident-probe",
		Loops:      verifyLoops + readRounds*len(files) + dropLoops,
		VmRSSKB:    rssKB,
		VmHWMKB:    hwKB,
		VmRSSBytes: rssKB * 1024,
		VmHWMBytes: hwKB * 1024,
		HeapAlloc:  ms.HeapAlloc,
		LimitBytes: limitMemoryBytes,
		Pass:       hwKB*1024 <= limitMemoryBytes && int64(ms.HeapAlloc) < limitMemoryBytes,
	}
	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(res); err != nil {
		fmt.Fprintln(os.Stderr, "probe encode:", err)
		return 2
	}
	if !res.Pass {
		return 1
	}
	return 0
}

// gateResidentMemory 双口径裁决 8MB：门禁进程内组件观测集/活堆 +
// 重入最小探针子进程的真实 VmHWM。
func gateResidentMemory() Gate {
	g := Gate{
		ID:        "resident_memory_8mb",
		Name:      "常驻内存 ≤ 8MB",
		Criterion: "组件观测集/GC 活堆与最小常驻探针 VmHWM 均 ≤ 8 MiB",
		Threshold: "HeapAlloc < 8 MiB；resident-probe VmHWM <= 8 MiB",
	}
	// 组件口径：1 万次启动观测的保守常驻字节。
	files := privdrop.IncidentFiles()
	policy := privdrop.IncidentPolicy()
	target := privdrop.AppTarget()
	const n = 10000
	obs := make([]privdrop.Observation, 0, n)
	for i := 0; i < n; i++ {
		obs = append(obs, privdrop.ObserveDrop(i, target, policy, files))
	}
	retained := observationBytes(obs)
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	probe, probeErr := runResidentProbeSubprocess()
	var problems []string
	if retained >= limitMemoryBytes {
		problems = append(problems, fmt.Sprintf("观测集保守保留 %d 字节 >= 8MiB", retained))
	}
	if int64(ms.HeapAlloc) >= limitMemoryBytes {
		problems = append(problems, fmt.Sprintf("门禁进程 GC 后活堆 %d 字节 >= 8MiB", ms.HeapAlloc))
	}
	if probeErr != nil {
		problems = append(problems, probeErr.Error())
	} else if !probe.Pass {
		problems = append(problems, fmt.Sprintf("常驻探针 VmHWM %.3f MiB 超过 8MiB",
			float64(probe.VmHWMBytes)/(1<<20)))
	}
	g.Pass = len(problems) == 0
	if probeErr == nil {
		g.Measured = fmt.Sprintf("观测集 %d 条 retained %.3f MiB、门禁活堆 %.3f MiB；探针 VmRSS %.3f/VmHWM %.3f MiB",
			n, float64(retained)/(1<<20), float64(ms.HeapAlloc)/(1<<20),
			float64(probe.VmRSSBytes)/(1<<20), float64(probe.VmHWMBytes)/(1<<20))
		g.Metrics = map[string]any{
			"observations":        n,
			"retained_bytes":      retained,
			"retained_mib":        round3(float64(retained) / (1 << 20)),
			"gate_heapalloc_mib":  round3(float64(ms.HeapAlloc) / (1 << 20)),
			"probe_vmrss_kb":      probe.VmRSSKB,
			"probe_vmhwm_kb":      probe.VmHWMKB,
			"probe_vmhwm_mib":     round3(float64(probe.VmHWMBytes) / (1 << 20)),
			"probe_heapalloc_mib": round3(float64(probe.HeapAlloc) / (1 << 20)),
			"limit_bytes":         limitMemoryBytes,
		}
	} else {
		g.Measured = fmt.Sprintf("观测集 retained %.3f MiB、活堆 %.3f MiB；探针执行失败",
			float64(retained)/(1<<20), float64(ms.HeapAlloc)/(1<<20))
		g.Metrics = map[string]any{"retained_bytes": retained, "heapalloc_bytes": ms.HeapAlloc}
	}
	if !g.Pass {
		g.Detail = joinProblems(problems)
	}
	return g
}

func runResidentProbeSubprocess() (residentProbeResult, error) {
	var zero residentProbeResult
	exe, err := os.Executable()
	if err != nil {
		return zero, err
	}
	cmd := exec.Command(exe, "--resident-probe")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	line := bytes.TrimSpace(stdout.Bytes())
	if len(line) > 0 {
		parts := bytes.Split(line, []byte{'\n'})
		var res residentProbeResult
		if jerr := json.Unmarshal(bytes.TrimSpace(parts[len(parts)-1]), &res); jerr == nil {
			// 探针会先输出 JSON 再以退出码表达结论；有 JSON 就把实测值
			// 交回门禁裁决，退出码仅在无 JSON 时视为运行失败。
			return res, nil
		}
	}
	if runErr != nil {
		return zero, fmt.Errorf("内存探针运行失败: %w; stderr=%s; stdout=%s", runErr, stderr.String(), stdout.String())
	}
	return zero, fmt.Errorf("内存探针未输出 JSON; stdout=%s", stdout.String())
}

// gateConcurrentConsistency：32 worker×250 次并发启动指纹唯一，
// 外加 16×100 次并发半降指纹唯一。
func gateConcurrentConsistency() Gate {
	g := Gate{
		ID:        "concurrent_consistency",
		Name:      "并发启动降权结果一致",
		Criterion: "任意并发启动的最终凭据指纹/残留/读裁决完全相同，race 干净",
		Threshold: "8000 次启动指纹数=1；并发半降 1600 次指纹数=1；不一致 0",
	}
	files := privdrop.IncidentFiles()
	policy := privdrop.IncidentPolicy()
	target := privdrop.AppTarget()
	const workers, per = 32, 250
	var wg sync.WaitGroup
	var mu sync.Mutex
	fps := map[string]int{}
	var bad atomic.Int64
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				obs := privdrop.ObserveDrop(worker*per+i, target, policy, files)
				if !obs.OK || obs.ResidualCount != 0 || obs.UnauthorizedRead != 0 ||
					obs.DeniedReads != privdrop.IncidentFileCount {
					bad.Add(1)
					return
				}
				mu.Lock()
				fps[obs.Fingerprint]++
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()

	halfFPS := map[string]int{}
	const hw, hp = 16, 100
	var hbad atomic.Int64
	var hwg sync.WaitGroup
	for w := 0; w < hw; w++ {
		hwg.Add(1)
		go func() {
			defer hwg.Done()
			for i := 0; i < hp; i++ {
				res, v, _, _, _ := privdrop.HalfDrop(16)
				if !res.OK || !v.OK || v.ResidualCount != 0 {
					hbad.Add(1)
					return
				}
				mu.Lock()
				halfFPS[res.Final.Fingerprint()]++
				mu.Unlock()
			}
		}()
	}
	hwg.Wait()

	var problems []string
	wantFP := (&privdrop.Creds{UID: privdrop.AppUID, GID: privdrop.AppGID, Groups: []int{privdrop.AppGID}}).Fingerprint()
	if bad.Load() != 0 {
		problems = append(problems, fmt.Sprintf("并发启动不安全结果 %d 次", bad.Load()))
	}
	if len(fps) != 1 || fps[wantFP] != workers*per {
		problems = append(problems, fmt.Sprintf("启动指纹不一致: 指纹种类=%d，期望指纹计数=%d", len(fps), fps[wantFP]))
	}
	if hbad.Load() != 0 || len(halfFPS) != 1 {
		problems = append(problems, fmt.Sprintf("并发半降不一致: bad=%d 指纹种类=%d", hbad.Load(), len(halfFPS)))
	}
	g.Pass = len(problems) == 0
	g.Measured = fmt.Sprintf("%d worker×%d=%d 次启动指纹唯一（计数 %d）；%d×%d=%d 次并发半降指纹唯一；不一致 0",
		workers, per, workers*per, fps[wantFP], hw, hp, hw*hp)
	g.Metrics = map[string]any{
		"launches":          workers * per,
		"fingerprint_kinds": len(fps),
		"mismatches":        bad.Load(),
		"half_launches":     hw * hp,
		"half_fingerprints": len(halfFPS),
		"half_mismatches":   hbad.Load(),
		"race_verified_by":  "scripts/verify_privdrop.sh -race",
	}
	if !g.Pass {
		g.Detail = joinProblems(problems)
	}
	return g
}

// gateHalfBoundary：只降一半边界的正确性、精确对半拒绝与性能不退化。
func gateHalfBoundary() Gate {
	g := Gate{
		ID:        "half_drop_boundary",
		Name:      "只降一半边界不退化",
		Criterion: "2 组最小对半与 64 组 32/32 精确；奇数/越界拒绝；保留组访问不丢",
		Threshold: "n=1/n=32 残留 0 且组集合精确；非法对半 ErrNotHalf；平均 < 1ms",
	}
	var problems []string

	plan1, policy1, target1, files1 := privdrop.BuildHalfScenario(1)
	if len(plan1.Keep) != 1 || len(plan1.Drop) != 1 || plan1.Drop[0] != privdrop.SecretGroupGID {
		problems = append(problems, fmt.Sprintf("n=1 场景构造错误: %+v", plan1))
	}
	res1, v1, _, _, _ := privdrop.HalfDrop(1)
	if res1 == nil || !res1.OK || !v1.OK || v1.ResidualCount != 0 {
		problems = append(problems, fmt.Sprintf("n=1 半降失败: %+v v=%+v", res1, v1))
	}
	if !intEqual(res1.Final.Groups, []int{privdrop.HalfKeepBase}) {
		problems = append(problems, fmt.Sprintf("n=1 最终组 %v != [%d]", res1.Final.Groups, privdrop.HalfKeepBase))
	}
	sec := privdrop.DecideRead(res1.Final, files1[0], policy1, target1)
	kept := privdrop.DecideRead(res1.Final, files1[1], policy1, target1)
	if sec.Allowed {
		problems = append(problems, "撤销的机密组文件在半降后仍可读")
	}
	if !kept.Allowed || kept.Source != privdrop.ReadGroup || kept.ViaResidual {
		problems = append(problems, fmt.Sprintf("保留半边组文件访问异常: %+v", kept))
	}

	plan32, _, _, _ := privdrop.BuildHalfScenario(32)
	res32, v32, _, _, _ := privdrop.HalfDrop(32)
	if len(plan32.Keep) != 32 || len(plan32.Drop) != 32 || !res32.OK || !v32.OK || v32.ResidualCount != 0 {
		problems = append(problems, fmt.Sprintf("n=32 对半规模失败: keep=%d drop=%d resOK=%v v=%+v",
			len(plan32.Keep), len(plan32.Drop), res32.OK, v32))
	}
	if !intEqualSorted(res32.Final.Groups, plan32.Keep) {
		problems = append(problems, "n=32 最终组集合不等于保留半边")
	}
	for _, bad := range plan32.Drop {
		for _, got := range res32.Final.Groups {
			if got == bad {
				problems = append(problems, fmt.Sprintf("撤销组 %d 残留", bad))
			}
		}
	}

	if _, _, err := privdrop.SplitExactHalf([]int{1000, 1001, 2000}, map[int]bool{1001: true}); !errors.Is(err, privdrop.ErrNotHalf) {
		problems = append(problems, fmt.Sprintf("奇数组对半应拒绝: %v", err))
	}
	if _, _, err := privdrop.SplitExactHalf([]int{1000, 1001}, map[int]bool{9999: true}); !errors.Is(err, privdrop.ErrNotHalf) {
		problems = append(problems, fmt.Sprintf("组外撤销 GID 应拒绝: %v", err))
	}

	const n = 50000
	start := time.Now()
	for i := 0; i < n; i++ {
		res, _, _, _, _ := privdrop.HalfDrop(1)
		gateSink = res
	}
	avg := time.Since(start) / n
	if avg >= limitDropLatency {
		problems = append(problems, fmt.Sprintf("5 万次 n=1 半降平均 %s 超 1ms", avg))
	}
	g.Pass = len(problems) == 0
	g.Measured = fmt.Sprintf("n=1（2 组）与 n=32（64 组 32/32）精确对半、残留 0；机密组拒绝/保留组可读；5 万次半降平均 %s", avg)
	g.Metrics = map[string]any{
		"min_boundary_pairs": 1,
		"scale_pairs":        32,
		"perf_iterations":    n,
		"half_drop_avg_ns":   float64(avg.Nanoseconds()),
		"threshold_ns":       limitDropLatency.Nanoseconds(),
	}
	if !g.Pass {
		g.Detail = joinProblems(problems)
	}
	return g
}

// gateRealSyscallPath：重入 --real-probe 验证真实 syscall 后端。
// 非 root 环境探针透明跳过（模型+真实 EPERM 测试覆盖规则）；root 环境
// 探针执行真实降权并回读复核。
func gateRealSyscallPath() Gate {
	g := Gate{
		ID:        "real_syscall_path",
		Name:      "真实 syscall 降权后端",
		Criterion: "Linux 后端按规范顺序调用 setgroups/setgid/setuid 并回读复核",
		Threshold: "探针 pass=true（非 root 跳过 / root 真实降权复核通过）",
	}
	exe, err := os.Executable()
	if err != nil {
		g.Pass, g.Detail = false, err.Error()
		return g
	}
	cmd := exec.Command(exe, "--real-probe")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		// 探针在非 root 时自身退出码为 0（JSON pass=true）；若子进程失败。
		g.Pass = false
		g.Detail = fmt.Sprintf("real-probe 运行失败: %v; stderr=%s; stdout=%s", err, stderr.String(), stdout.String())
		g.Measured = "探针子进程执行失败"
		return g
	}
	line := bytes.TrimSpace(stdout.Bytes())
	parts := bytes.Split(line, []byte{'\n'})
	var rep privdrop.RealReport
	if err := json.Unmarshal(bytes.TrimSpace(parts[len(parts)-1]), &rep); err != nil {
		g.Pass = false
		g.Detail = fmt.Sprintf("解析 real-probe JSON 失败: %v; output=%s", err, stdout.String())
		return g
	}
	g.Pass = rep.Pass
	if rep.Skipped {
		g.Measured = fmt.Sprintf("非 root 环境（euid=%d）真实探针跳过；Linux 后端编译就绪，EPERM 规则由真实内核测试实测", rep.EUID)
		g.Metrics = map[string]any{"skipped": true, "euid": rep.EUID}
	} else {
		g.Measured = fmt.Sprintf("真实降权 euid=%d→uid=%d gid=%d groups=%v matches=%v regain=%v",
			rep.EUID, rep.FinalUID, rep.FinalGID, rep.FinalGroups, rep.MatchesTarget, rep.CanRegainRoot)
		g.Metrics = map[string]any{
			"skipped":         false,
			"euid":            rep.EUID,
			"final_uid":       rep.FinalUID,
			"final_gid":       rep.FinalGID,
			"matches_target":  rep.MatchesTarget,
			"can_regain_root": rep.CanRegainRoot,
			"steps":           len(rep.Steps),
		}
	}
	if !g.Pass && rep.Reason != "" {
		g.Detail = rep.Reason
	}
	return g
}

// ---- 辅助 ----

func quantiles(samples []float64) (median, p95, p99, best float64) {
	s := append([]float64(nil), samples...)
	sort.Float64s(s)
	n := len(s)
	median = s[n/2]
	p95 = s[int(float64(n-1)*0.95)]
	p99 = s[int(float64(n-1)*0.99)]
	best = s[0]
	return
}

func readStatusKB(prefix string) int64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, prefix) {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					return v
				}
			}
		}
	}
	return 0
}

func observationBytes(obs []privdrop.Observation) int64 {
	var total int64
	for i := range obs {
		o := obs[i]
		total += 160 + int64(len(o.Fingerprint)) + int64(cap(o.Groups))*8
	}
	return total
}

func intEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func intEqualSorted(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	aa := append([]int(nil), a...)
	bb := append([]int(nil), b...)
	sort.Ints(aa)
	sort.Ints(bb)
	return intEqual(aa, bb)
}

func joinProblems(ps []string) string { return strings.Join(ps, "；") }
func round1(v float64) float64        { return float64(int64(v*10+0.5)) / 10 }
func round3(v float64) float64        { return float64(int64(v*1000+0.5)) / 1000 }
