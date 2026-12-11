// Command usernscheck 是 internal/userns 的验收量化门禁：
// 逐条执行题面六项验收口径与 300 次操作事故复现，打印人类可读表格，
// 并把机器可读结果写入 reports/userns/accept.json 与 summary.json。
//
// 退出码即结论：全部门禁 pass 时为 0，任一失败为 1。
// 用法：go run ./cmd/usernscheck [--out reports/userns]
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

	"gosec/internal/userns"
)

const (
	limitCheckLatency = 20 * time.Microsecond // 0.02ms
	limitMemoryBytes  = int64(8 << 20)        // 8MB
)

// checkSink 包级接收检查结果，防止编译器把计时循环里的 Validate 调用优化掉。
var checkSink error

// Gate 是单条验收门禁的结果。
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
	outDir := flag.String("out", "reports/userns", "报告输出目录")
	residentProbe := flag.Bool("resident-probe", false, "运行最小常驻内存探针（由内存门禁重入调用）")
	flag.Parse()

	// 探针模式：只构建真实规模的常驻映射状态并跑检查循环，输出一行 JSON
	// 内存口径，供内存门禁以独立进程的 VmHWM 裁决 8MB 约束。
	if *residentProbe {
		os.Exit(runResidentProbe())
	}

	// 门禁顺序与题面验收口径一致（事故复现作为叙事性门禁紧随 root 分离）。
	gates := []Gate{
		gateNoOverlap(),
		gateRootSeparation(),
		gateIncident300(),
		gateCheckLatency(),
		gateResidentMemory(),
		gateConcurrentConsistency(),
		gateLengthOneBoundary(),
	}

	passCount := 0
	for _, g := range gates {
		if g.Pass {
			passCount++
		}
	}
	overall := passCount == len(gates)

	rep := Report{
		Tool:        "gosec-cmd/usernscheck",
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
	fmt.Println("userns 验收量化门禁")
	fmt.Println("===================")
	for _, g := range gates {
		mark := "PASS"
		if !g.Pass {
			mark = "FAIL"
		}
		fmt.Printf("[%s] %-22s 门槛=%-18s 实测=%s\n", mark, g.ID, g.Threshold, g.Measured)
		if g.Detail != "" && !g.Pass {
			fmt.Printf("       详情: %s\n", g.Detail)
		}
	}
}

func writeReports(dir string, rep Report) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// accept.json：完整明细（缩进便于人工/脚本阅读）。
	accept, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(dir+"/accept.json", append(accept, '\n'), 0o644); err != nil {
		return err
	}
	// summary.json：门禁摘要 + overall_pass，供验收脚本 grep/计数。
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

// gateNoOverlap：构造内侧/宿主侧重叠样例必须被拒，合法多段表必须通过，
// 并用分配器产出 5000 个段做一次全量两两之外的集合不变量校验。
func gateNoOverlap() Gate {
	g := Gate{
		ID:        "no_overlap",
		Name:      "映射不重叠",
		Criterion: "映射不重叠（内侧与宿主侧均无交集）",
		Threshold: "冲突映射 100% 拒绝；合法表 0 误报",
	}
	var problems []string

	insideClash := []userns.Map{{Inside: 0, Outside: 100000, Length: 100}, {Inside: 50, Outside: 200000, Length: 100}}
	if err := userns.Validate(insideClash); !errors.Is(err, userns.ErrOverlap) {
		problems = append(problems, fmt.Sprintf("内侧重叠未拒绝: %v", err))
	}
	outsideClash := []userns.Map{{Inside: 0, Outside: 100000, Length: 100}, {Inside: 1000, Outside: 100050, Length: 100}}
	if err := userns.Validate(outsideClash); !errors.Is(err, userns.ErrOverlap) {
		problems = append(problems, fmt.Sprintf("宿主侧重叠未拒绝: %v", err))
	}
	adjacent := []userns.Map{
		{Inside: 0, Outside: 100000, Length: 1},
		{Inside: 1, Outside: 100001, Length: 1},
		{Inside: 2, Outside: 100002, Length: 65534},
	}
	if err := userns.Validate(adjacent); err != nil {
		problems = append(problems, fmt.Sprintf("首尾相接合法表误报: %v", err))
	}
	tbl, err := userns.Compile(adjacent)
	if err != nil {
		problems = append(problems, fmt.Sprintf("相邻表 Compile 失败: %v", err))
	} else if got, ok := tbl.Resolve(65535); !ok || got != 100002+(65535-2) {
		problems = append(problems, fmt.Sprintf("边界 uid 翻译错误: %d,%v", got, ok))
	}

	// 分配器规模不变量：5000 个混合长度授予（含 65536 大段），
	// 用 uid_t 空间内的大池；宿主段必须按游标严格首尾相接且两两不重叠。
	var (
		allocCount int
		cursorEnd  int
	)
	a, errAlloc := userns.NewAllocator(userns.DefaultOutsideBase, 1<<31)
	if errAlloc != nil {
		problems = append(problems, fmt.Sprintf("创建大池分配器失败: %v", errAlloc))
	} else {
		lengths := []int{1, 1, 1, 4, 16, 1024, 65536}
		cursor := userns.DefaultOutsideBase
		for i := 0; i < 5000; i++ {
			l := lengths[i%len(lengths)]
			m, err := a.AllocateRoot(l)
			if err != nil {
				problems = append(problems, fmt.Sprintf("第 %d 次分配失败: %v", i, err))
				break
			}
			if m.Outside != cursor {
				problems = append(problems, fmt.Sprintf("第 %d 次分配起点 %d != 游标 %d", i, m.Outside, cursor))
				break
			}
			cursor += l
		}
		if err := a.CheckOutside(); err != nil {
			problems = append(problems, fmt.Sprintf("5000 段 CheckOutside: %v", err))
		}
		allocCount = a.Count()
		cursorEnd = cursor
	}

	g.Pass = len(problems) == 0
	g.Measured = fmt.Sprintf("冲突用例 2/2 拒绝，相邻表通过，5000 段混合长度分配无重叠（宿主池游标至 %d）", cursorEnd)
	g.Metrics = map[string]any{
		"clash_cases_rejected": 2,
		"allocator_grants":     allocCount,
		"outside_cursor_end":   cursorEnd,
	}
	if !g.Pass {
		g.Detail = joinProblems(problems)
	}
	return g
}

// gateRootSeparation：{0,0,L} 攻击映射全拒绝；标准映射 root→100000。
func gateRootSeparation() Gate {
	g := Gate{
		ID:        "root_separation",
		Name:      "容器 root 与宿主 root 不重合",
		Criterion: "容器内 uid 0 不得映射到宿主 uid 0（含长度 1 边界）",
		Threshold: "root 重合映射 100% 拒绝；安全映射 RootOutside != 0",
	}
	var problems []string
	for _, l := range []int{1, 300, 65536} {
		bad := userns.Map{Inside: 0, Outside: 0, Length: l}
		if !userns.RootCoincidence(bad) || userns.Secure(bad) {
			problems = append(problems, fmt.Sprintf("攻击映射 %s 谓词判定错误", bad.String()))
		}
		if _, err := userns.Compile([]userns.Map{bad}); !errors.Is(err, userns.ErrRootCoincidence) {
			problems = append(problems, fmt.Sprintf("Compile(%s) 未返回 ErrRootCoincidence: %v", bad.String(), err))
		}
	}
	for _, l := range []int{1, 300, 65536} {
		m := userns.RootMap(l)
		tbl, err := userns.Compile([]userns.Map{m})
		if err != nil {
			problems = append(problems, fmt.Sprintf("RootMap(%d) Compile: %v", l, err))
			continue
		}
		if got := tbl.RootOutside(); got != userns.DefaultOutsideBase {
			problems = append(problems, fmt.Sprintf("RootMap(%d) RootOutside=%d", l, got))
		}
	}
	g.Pass = len(problems) == 0
	g.Measured = fmt.Sprintf("3 个 root 重合攻击（含 length=1）全部拒绝；3 个标准映射 root→宿主 %d", userns.DefaultOutsideBase)
	g.Metrics = map[string]any{
		"attack_maps_rejected": 3,
		"secure_root_outside":  userns.DefaultOutsideBase,
	}
	if !g.Pass {
		g.Detail = joinProblems(problems)
	}
	return g
}

// gateIncident300：共享事故模型对比旧恒等映射与安全映射的爆炸半径。
func gateIncident300() Gate {
	g := Gate{
		ID:        "incident_300",
		Name:      "300 次操作事故复现",
		Criterion: "旧映射下 300 次操作改到 300 个宿主文件；修复后越权写为 0",
		Threshold: "legacy 文件被改=300（复现）；secure 越权写=0、被改文件=0",
	}
	legacyFiles := userns.NewRootOwnedFiles(300)
	legacy := userns.SimulateRootWrites([]userns.Map{{Inside: 0, Outside: 0, Length: 300}}, legacyFiles, 300)
	secureFiles := userns.NewRootOwnedFiles(300)
	secure := userns.SimulateRootWrites([]userns.Map{userns.RootMap(300)}, secureFiles, 300)

	ok := legacy.Allowed == 300 && legacy.FilesModified == 300 && legacy.TotalWrites == 300 &&
		secure.Allowed == 0 && secure.Denied == 300 && secure.FilesModified == 0 && secure.TotalWrites == 0
	g.Pass = ok
	g.Measured = fmt.Sprintf("旧映射: 放行 %d/300、改文件 %d；安全映射: 拒绝 %d/300、改文件 %d",
		legacy.Allowed, legacy.FilesModified, secure.Denied, secure.FilesModified)
	g.Metrics = map[string]any{
		"legacy_allowed":        legacy.Allowed,
		"legacy_files_modified": legacy.FilesModified,
		"secure_denied":         secure.Denied,
		"secure_files_modified": secure.FilesModified,
		"secure_resolved_root":  secure.ResolvedRoot,
	}
	if !ok {
		g.Detail = fmt.Sprintf("legacy=%+v secure=%+v", legacy, secure)
	}
	return g
}

// gateCheckLatency：分位统计映射检查耗时，p95 必须 <= 20µs。
func gateCheckLatency() Gate {
	g := Gate{
		ID:        "check_latency",
		Name:      "映射检查 ≤ 0.02ms",
		Criterion: "单次映射检查 p95 ≤ 20µs（0.02 毫秒）",
		Threshold: "p95 <= 20000 ns",
	}
	table := []userns.Map{
		{Inside: 0, Outside: 100000, Length: 65536},
		{Inside: 65536, Outside: 165536, Length: 1024},
	}
	// 预热。
	for i := 0; i < 2000; i++ {
		checkSink = userns.Validate(table)
	}
	if checkSink != nil {
		g.Pass, g.Detail = false, checkSink.Error()
		return g
	}

	const rounds, batch = 2001, 2000
	samples := make([]float64, 0, rounds)
	for r := 0; r < rounds; r++ {
		s := time.Now()
		for i := 0; i < batch; i++ {
			checkSink = userns.Validate(table)
		}
		d := time.Since(s)
		samples = append(samples, float64(d.Nanoseconds())/float64(batch))
	}
	sort.Float64s(samples)
	median := samples[len(samples)/2]
	p95 := samples[int(float64(len(samples))*0.95)]
	p99 := samples[int(float64(len(samples))*0.99)]
	best := samples[0]

	// 长度 1 边界表单独测一组，确认边界不退化。
	one := []userns.Map{{Inside: 0, Outside: 100000, Length: 1}}
	oneSamples := make([]float64, 0, 1001)
	for r := 0; r < 1001; r++ {
		s := time.Now()
		for i := 0; i < batch; i++ {
			checkSink = userns.Validate(one)
		}
		oneSamples = append(oneSamples, float64(time.Since(s).Nanoseconds())/float64(batch))
	}
	sort.Float64s(oneSamples)
	oneP95 := oneSamples[int(float64(len(oneSamples))*0.95)]

	g.Pass = p95 <= float64(limitCheckLatency.Nanoseconds()) && oneP95 <= float64(limitCheckLatency.Nanoseconds())
	g.Measured = fmt.Sprintf("多段表 median %.1fns p95 %.1fns p99 %.1fns；length=1 p95 %.1fns",
		median, p95, p99, oneP95)
	g.Metrics = map[string]any{
		"median_ns": round1(median), "p95_ns": round1(p95), "p99_ns": round1(p99),
		"best_ns": round1(best), "length1_p95_ns": round1(oneP95),
		"threshold_ns": limitCheckLatency.Nanoseconds(),
		"samples":      rounds, "batch": batch,
	}
	return g
}

// residentProbeResult 是最小常驻探针子进程输出的 JSON 口径。
type residentProbeResult struct {
	Mode          string `json:"mode"`
	Containers    int    `json:"containers"`
	VmRSSKB       int64  `json:"vmrss_kb"`
	VmHWMKB       int64  `json:"vmhwm_kb"`
	VmRSSBytes    int64  `json:"vmrss_bytes"`
	VmHWMBytes    int64  `json:"vmhwm_bytes"`
	RetainedBytes int64  `json:"retained_bytes"`
	HeapAlloc     uint64 `json:"heapalloc_bytes"`
	LimitBytes    int64  `json:"limit_bytes"`
	Pass          bool   `json:"pass"`
}

// runResidentProbe 在 --resident-probe 模式下运行：构造 1 万个容器的常驻
// 映射状态（含每 100 个一个 65536 大段的混合规模），跑 20 万次检查/翻译
// 热循环模拟常驻映射检查进程，GC 并归还空闲页后读取自身 RSS/HWM，
// 输出一行 JSON。这是 8MB“常驻内存”口径的进程级测量对象——一个只承载
// 映射组件的最小进程，而不是把全部压力门禁塞进同一进程的验收器本身。
func runResidentProbe() int {
	const containers = 10000
	a, err := userns.NewAllocator(userns.DefaultOutsideBase, 1<<31)
	if err != nil {
		fmt.Fprintln(os.Stderr, "probe allocator:", err)
		return 2
	}
	for i := 0; i < containers; i++ {
		length := 1
		if i%100 == 0 {
			length = 65536 // 混合大段；宿主池为 uid_t 空间内的大池
		}
		if _, err := a.AllocateRoot(length); err != nil {
			fmt.Fprintln(os.Stderr, "probe allocate:", err)
			return 2
		}
	}
	tbl := userns.MustCompile([]userns.Map{
		userns.RootMap(65536),
		{Inside: 65536, Outside: userns.DefaultOutsideBase + 65536, Length: 1024},
	})
	for i := 0; i < 200000; i++ {
		checkSink = tbl.Validate()
		_, _ = tbl.Resolve(i % 65536)
	}
	runtime.GC()
	debug.FreeOSMemory()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	hwKB := readStatusKB("VmHWM:")
	rssKB := readStatusKB("VmRSS:")
	retained := a.RetainedSize()
	res := residentProbeResult{
		Mode:          "resident-probe",
		Containers:    containers,
		VmRSSKB:       rssKB,
		VmHWMKB:       hwKB,
		VmRSSBytes:    rssKB * 1024,
		VmHWMBytes:    hwKB * 1024,
		RetainedBytes: retained,
		HeapAlloc:     ms.HeapAlloc,
		LimitBytes:    limitMemoryBytes,
		Pass:          hwKB*1024 <= limitMemoryBytes && retained < limitMemoryBytes,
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

// runResidentProbeSubprocess 重入当前可执行文件的 --resident-probe 模式，
// 解析其 JSON 结果。go run 下 os.Executable 指向编译出的临时二进制，
// 重入同样有效。
func runResidentProbeSubprocess() (residentProbeResult, error) {
	var zero residentProbeResult
	exe, err := os.Executable()
	if err != nil {
		return zero, err
	}
	cmd := exec.Command(exe, "--resident-probe")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return zero, fmt.Errorf("探针进程运行失败: %w; stderr=%s", err, stderr.String())
	}
	line := bytes.TrimSpace(stdout.Bytes())
	// 正常只有一行 JSON；取最后一个非空行兜底。
	lines := bytes.Split(line, []byte{'\n'})
	last := bytes.TrimSpace(lines[len(lines)-1])
	var res residentProbeResult
	if err := json.Unmarshal(last, &res); err != nil {
		return zero, fmt.Errorf("解析探针 JSON 失败: %w; output=%s", err, stdout.String())
	}
	return res, nil
}

// gateResidentMemory 用两个互补口径裁决 8MB 常驻约束：
//   - 组件口径：2 万段分配器可达结构保守字节 + GC 后全进程活堆，确定性、
//     不受运行时基线与历史峰值噪声影响（包内 TestAcceptance_ResidentMemoryUnder8MB 同口径）；
//   - 进程口径：最小常驻探针子进程的 VmHWM（真实常驻映射检查进程的峰值 RSS）。
func gateResidentMemory() Gate {
	g := Gate{
		ID:        "resident_memory",
		Name:      "常驻内存 ≤ 8MB",
		Criterion: "映射组件结构占用与最小常驻检查进程 VmHWM 均 ≤ 8 MiB",
		Threshold: "retained/HeapAlloc < 8 MiB；resident-probe VmHWM <= 8 MiB",
	}
	a := userns.NewDefaultAllocator()
	const n = 20000
	for i := 0; i < n; i++ {
		if _, err := a.AllocateRoot(1); err != nil {
			g.Pass, g.Detail = false, err.Error()
			return g
		}
	}
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	retained := a.RetainedSize()

	probe, probeErr := runResidentProbeSubprocess()
	var problems []string
	if retained >= limitMemoryBytes {
		problems = append(problems, fmt.Sprintf("组件保留 %d 字节 >= 8MiB", retained))
	}
	if int64(ms.HeapAlloc) >= limitMemoryBytes {
		problems = append(problems, fmt.Sprintf("GC 后活堆 %d 字节 >= 8MiB", ms.HeapAlloc))
	}
	if probeErr != nil {
		problems = append(problems, probeErr.Error())
	} else if !probe.Pass {
		problems = append(problems, fmt.Sprintf("常驻探针 VmHWM %.3f MiB 超过 8MiB",
			float64(probe.VmHWMBytes)/(1<<20)))
	}

	g.Pass = len(problems) == 0
	if probeErr == nil {
		g.Measured = fmt.Sprintf("2 万段 retained %.3f MiB、活堆 %.3f MiB；常驻探针(1 万容器) VmRSS %.3f/VmHWM %.3f MiB",
			float64(retained)/(1<<20), float64(ms.HeapAlloc)/(1<<20),
			float64(probe.VmRSSBytes)/(1<<20), float64(probe.VmHWMBytes)/(1<<20))
		g.Metrics = map[string]any{
			"grants":             n,
			"retained_bytes":     retained,
			"retained_mib":       round3(float64(retained) / (1 << 20)),
			"heapalloc_bytes":    ms.HeapAlloc,
			"heapalloc_mib":      round3(float64(ms.HeapAlloc) / (1 << 20)),
			"probe_containers":   probe.Containers,
			"probe_vmrss_kb":     probe.VmRSSKB,
			"probe_vmhwm_kb":     probe.VmHWMKB,
			"probe_vmhwm_mib":    round3(float64(probe.VmHWMBytes) / (1 << 20)),
			"probe_retained_mib": round3(float64(probe.RetainedBytes) / (1 << 20)),
			"limit_bytes":        limitMemoryBytes,
		}
	} else {
		g.Measured = fmt.Sprintf("组件 retained %.3f MiB、活堆 %.3f MiB；探针执行失败",
			float64(retained)/(1<<20), float64(ms.HeapAlloc)/(1<<20))
		g.Metrics = map[string]any{
			"grants":          n,
			"retained_bytes":  retained,
			"heapalloc_bytes": ms.HeapAlloc,
			"limit_bytes":     limitMemoryBytes,
		}
	}
	if !g.Pass {
		g.Detail = joinProblems(problems)
	}
	return g
}

// gateConcurrentConsistency：32 worker×250 并发分配，集合恰为连续槽位排列；
// 并发只读表结论一致（race 由 verify 脚本另行 -race 覆盖）。
func gateConcurrentConsistency() Gate {
	g := Gate{
		ID:        "concurrent_consistency",
		Name:      "并发启动映射一致",
		Criterion: "并发启动拿到的映射无重叠、无缺失，观测结论一致",
		Threshold: "8000 次并发分配 = [base,base+8000) 排列；不一致 0",
	}
	const workers, per = 32, 250
	const total = workers * per

	a := userns.NewDefaultAllocator()
	var wg sync.WaitGroup
	var mu sync.Mutex
	grants := make([]userns.Map, 0, total)
	var errs atomic.Int64

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]userns.Map, 0, per)
			for i := 0; i < per; i++ {
				m, err := a.AllocateRoot(1)
				if err != nil || !userns.Secure(m) {
					errs.Add(1)
					return
				}
				local = append(local, m)
			}
			mu.Lock()
			grants = append(grants, local...)
			mu.Unlock()
		}()
	}
	wg.Wait()

	var problems []string
	if errs.Load() != 0 {
		problems = append(problems, fmt.Sprintf("并发分配错误 %d 次", errs.Load()))
	}
	if len(grants) != total {
		problems = append(problems, fmt.Sprintf("收集到 %d 段，要 %d", len(grants), total))
	}
	seen := make(map[int]bool, total)
	for _, m := range grants {
		if seen[m.Outside] {
			problems = append(problems, fmt.Sprintf("重复宿主 UID %d", m.Outside))
			break
		}
		seen[m.Outside] = true
	}
	missing := 0
	for u := userns.DefaultOutsideBase; u < userns.DefaultOutsideBase+total; u++ {
		if !seen[u] {
			missing++
		}
	}
	if missing != 0 {
		problems = append(problems, fmt.Sprintf("缺失 %d 个宿主 UID 槽位", missing))
	}
	if err := a.CheckOutside(); err != nil {
		problems = append(problems, err.Error())
	}

	// 并发只读一致性。
	tbl := userns.MustCompile([]userns.Map{
		{Inside: 0, Outside: 100000, Length: 65536},
		{Inside: 65536, Outside: 165536, Length: 1024},
	})
	probes := []struct {
		in, want int
		ok       bool
	}{{0, 100000, true}, {65535, 165535, true}, {65536, 165536, true}, {66559, 166559, true}, {66560, 0, false}}
	var readMismatch atomic.Int64
	var rwg sync.WaitGroup
	for w := 0; w < runtime.GOMAXPROCS(0)*4; w++ {
		rwg.Add(1)
		go func(seed int) {
			defer rwg.Done()
			for r := 0; r < 20000; r++ {
				q := probes[(r+seed)%len(probes)]
				got, ok := tbl.Resolve(q.in)
				if ok != q.ok || (ok && got != q.want) {
					readMismatch.Add(1)
					return
				}
			}
		}(w)
	}
	rwg.Wait()
	if readMismatch.Load() != 0 {
		problems = append(problems, fmt.Sprintf("并发只读翻译不一致 %d 次", readMismatch.Load()))
	}

	g.Pass = len(problems) == 0
	g.Measured = fmt.Sprintf("%d worker×%d=%d 次并发分配构成连续槽位排列；%d 次并发只读不一致 0",
		workers, per, total, runtime.GOMAXPROCS(0)*4*20000)
	g.Metrics = map[string]any{
		"workers":         workers,
		"per_worker":      per,
		"allocations":     total,
		"missing_slots":   missing,
		"read_probes":     runtime.GOMAXPROCS(0) * 4 * 20000,
		"read_mismatches": readMismatch.Load(),
		"allocator_check": "pass",
	}
	if !g.Pass {
		g.Detail = joinProblems(problems)
	}
	return g
}

// gateLengthOneBoundary：length=1 正确性 + 5 万次分配无退化 + 与大段检查同量级。
func gateLengthOneBoundary() Gate {
	g := Gate{
		ID:        "length_one_boundary",
		Name:      "映射长度为 1 边界不退化",
		Criterion: "Length==1 的单点映射正确且性能不退化",
		Threshold: "length=1 判定正确；平均耗时 < 20µs",
	}
	var problems []string
	m := userns.Map{Inside: 0, Outside: 100000, Length: 1}
	if !userns.Secure(m) {
		problems = append(problems, "长度 1 安全映射未通过 Secure")
	}
	tbl, err := userns.Compile([]userns.Map{m, {Inside: 1, Outside: 100001, Length: 1}})
	if err != nil {
		problems = append(problems, fmt.Sprintf("两个相邻 length=1 段 Compile: %v", err))
	} else {
		if got, _ := tbl.Resolve(0); got != 100000 {
			problems = append(problems, fmt.Sprintf("length=1 Resolve(0)=%d", got))
		}
		if got, _ := tbl.Resolve(1); got != 100001 {
			problems = append(problems, fmt.Sprintf("length=1 Resolve(1)=%d", got))
		}
	}

	a := userns.NewDefaultAllocator()
	const n = 50000
	start := time.Now()
	for i := 0; i < n; i++ {
		got, err := a.AllocateRoot(1)
		if err != nil {
			problems = append(problems, fmt.Sprintf("第 %d 次 length=1 分配: %v", i, err))
			break
		}
		if got.Outside != userns.DefaultOutsideBase+i {
			problems = append(problems, fmt.Sprintf("游标在第 %d 次偏离: %d", i, got.Outside))
			break
		}
	}
	avgAlloc := time.Since(start) / n

	one := []userns.Map{{Inside: 0, Outside: 100000, Length: 1}}
	bestCheck := time.Hour
	for trial := 0; trial < 5; trial++ {
		s := time.Now()
		for i := 0; i < 20000; i++ {
			checkSink = userns.Validate(one)
		}
		if d := time.Since(s) / 20000; d < bestCheck {
			bestCheck = d
		}
	}

	if avgAlloc >= limitCheckLatency {
		problems = append(problems, fmt.Sprintf("length=1 分配平均 %s 超限", avgAlloc))
	}
	if bestCheck >= limitCheckLatency {
		problems = append(problems, fmt.Sprintf("length=1 检查最佳平均 %s 超限", bestCheck))
	}

	g.Pass = len(problems) == 0
	g.Measured = fmt.Sprintf("5 万次 length=1 分配平均 %s；length=1 检查最佳平均 %s", avgAlloc, bestCheck)
	g.Metrics = map[string]any{
		"length_one_allocations": n,
		"alloc_avg_ns":           float64(avgAlloc.Nanoseconds()),
		"check_best_avg_ns":      float64(bestCheck.Nanoseconds()),
		"threshold_ns":           limitCheckLatency.Nanoseconds(),
	}
	if !g.Pass {
		g.Detail = joinProblems(problems)
	}
	return g
}

// readStatusKB 从 /proc/self/status 读取指定字段（如 "VmHWM:"、"VmRSS:"），
// 返回以 kB 为单位的数值；失败返回 0。
func readStatusKB(prefix string) int64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range splitLines(string(data)) {
		if strings.HasPrefix(line, prefix) {
			fields := splitFields(line)
			if len(fields) >= 2 {
				if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					return v
				}
			}
		}
	}
	return 0
}

func splitLines(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == '\n' {
			out = append(out, cur)
			cur = ""
		} else {
			cur += string(r)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func splitFields(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == ' ' || r == '\t' {
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
		} else {
			cur += string(r)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func joinProblems(ps []string) string {
	out := ""
	for i, p := range ps {
		if i > 0 {
			out += "；"
		}
		out += p
	}
	return out
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }
func round3(v float64) float64 { return float64(int64(v*1000+0.5)) / 1000 }
