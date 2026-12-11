//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gosec/internal/cap"
	"gosec/internal/capconf"
	"gosec/internal/service"
)

// 这些别名让 main.go 不直接依赖 syscall 的细节。
type syscallSysProcAttr = syscall.SysProcAttr
type sysProcIDMap = syscall.SysProcIDMap

const (
	cloneNewUser = syscall.CLONE_NEWUSER
	cloneNewNet  = syscall.CLONE_NEWNET
)

// Check 是一项验收结果。
type Check struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail"`
}

// Report 是落盘报告。
type Report struct {
	Pass           bool         `json:"pass"`
	GeneratedAt    string       `json:"generatedAt"`
	GoVersion      string       `json:"goVersion"`
	Kernel         string       `json:"kernel"`
	CPUs           int          `json:"cpus"`
	Namespace      string       `json:"namespace"`
	Whitelist      string       `json:"whitelist"`
	LastCap        int          `json:"lastCap"`
	Before         Snapshot     `json:"before"`
	After          Snapshot     `json:"after"`
	Excess         int          `json:"excess"`
	BoundingExcess int          `json:"boundingExcess"`
	Latency        LatencyStats `json:"latency"`
	Memory         MemoryStats  `json:"memory"`
	Concurrency    Concurrency  `json:"concurrency"`
	Empty          EmptyResult  `json:"emptyWhitelist"`
	Incident       Incident     `json:"incident"`
	Service        ServiceStats `json:"service"`
	Checks         []Check      `json:"checks"`
}

// Snapshot 是能力视图的 JSON 形式。
type Snapshot struct {
	Effective   string `json:"effective"`
	Permitted   string `json:"permitted"`
	Inheritable string `json:"inheritable"`
	Ambient     string `json:"ambient"`
	Bounding    string `json:"bounding"`
	NoNewPrivs  bool   `json:"noNewPrivs"`
	Retained    int    `json:"retained"`
}

// subsetOf 判断快照中所有能力是否都落在白名单文本内。
func (s Snapshot) subsetOf(whitelist string) bool {
	allow, err := cap.Parse(whitelist)
	if err != nil {
		return false
	}
	for _, field := range []string{s.Effective, s.Permitted, s.Inheritable, s.Ambient, s.Bounding} {
		m, err := cap.Parse(field)
		if err != nil {
			return false
		}
		if !m.Subset(allow) {
			return false
		}
	}
	return true
}

// LatencyStats 是能力检查延迟（固定 2000 桶直方图，内存恒定）。
type LatencyStats struct {
	Samples  int     `json:"samples"`
	MeanNs   float64 `json:"meanNs"`
	P50Ns    int64   `json:"p50Ns"`
	P99Ns    int64   `json:"p99Ns"`
	MaxNs    int64   `json:"maxNs"`
	LimitNs  int64   `json:"limitNs"`
	Overflow int     `json:"overflowSamples"`
	BucketNs int64   `json:"bucketNs"`
}

// MemoryStats 是常驻内存。
type MemoryStats struct {
	VmHWMKiB int64   `json:"vmHWMKiB"`
	VmRSSKiB int64   `json:"vmRSSKiB"`
	MiB      float64 `json:"mib"`
	LimitMiB float64 `json:"limitMiB"`
}

// Concurrency 是并发启动观测。
type Concurrency struct {
	Procs         int      `json:"procs"`
	Launched      int      `json:"launched"`
	Snapshots     []string `json:"snapshots"`
	Distinct      int      `json:"distinct"`
	Consistent    bool     `json:"consistent"`
	ChecksPerProc int      `json:"checksPerProc"`
	Rejected      int      `json:"rejected"`
}

// EmptyResult 是空白名单边界。
type EmptyResult struct {
	BeforeRetained int    `json:"beforeRetained"`
	Retained       int    `json:"retained"`
	Effective      string `json:"effective"`
	Bounding       string `json:"bounding"`
	CheckExcess    string `json:"checkExcessBefore"`
	CheckAfter     string `json:"checkExcessAfter"`
	NotNoOp        bool   `json:"notNoOp"`
}

// Incident 是题面事故的复现结果。
type Incident struct {
	RetainedAtStart   int      `json:"retainedAtStart"`
	Extra             []string `json:"extraCapabilities"`
	HasNetAdmin       bool     `json:"hasNetAdmin"`
	HasSysTime        bool     `json:"hasSysTime"`
	RoutesBefore      int      `json:"routesWrittenBefore"`
	RoutesBeforeErr   string   `json:"routesBeforeErr,omitempty"`
	RoutesAfter       int      `json:"routesWrittenAfter"`
	RoutesAfterDenied int      `json:"routesDeniedAfter"`
	Attempts          int      `json:"attempts"`
	IsolatedNetns     bool     `json:"isolatedNetns"`
}

// ServiceStats 是服务进程的完整测量结果（同时也是 verify-child 的输出）。
type ServiceStats struct {
	Before         Snapshot     `json:"before"`
	After          Snapshot     `json:"after"`
	Excess         int          `json:"excess"`
	BoundingExcess int          `json:"boundingExcess"`
	Latency        LatencyStats `json:"latency"`
	Memory         MemoryStats  `json:"memory"`
	Incident       Incident     `json:"incident"`
	Requests       int          `json:"requests"`
	Checks         int          `json:"checks"`
	Passed         int          `json:"passed"`
	Rejected       int          `json:"rejected"`
}

func snap(rc capconf.RawCaps) Snapshot {
	return Snapshot{
		Effective:   rc.Caps.Effective.String(),
		Permitted:   rc.Caps.Permitted.String(),
		Inheritable: rc.Caps.Inheritable.String(),
		Ambient:     rc.Ambient.String(),
		Bounding:    rc.Bounding.String(),
		NoNewPrivs:  rc.NoNewPrivs,
		Retained:    (rc.Caps.Union() | rc.Ambient).Count(),
	}
}

// ---- verify-child：真实进程启动的完整测量 ----

func runVerifyChild(o Options) int {
	allow, err := cap.Parse(o.Whitelist)
	if err != nil {
		return 2
	}
	rep := &ServiceStats{}

	// 收敛前的能力视图。
	before, err := capconf.Inspect()
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取初始能力失败：%v\n", err)
		return 1
	}
	rep.Before = snap(before)
	rep.Incident = Incident{
		RetainedAtStart: before.Caps.Union().Count(),
		HasNetAdmin:     before.Caps.Effective.Has(12),
		HasSysTime:      before.Caps.Effective.Has(25),
		IsolatedNetns:   true,
		Attempts:        300,
		Extra:           before.Caps.Union().MaskDiff(allow).Names(),
	}

	// 事故复现（收敛前）：在隔离 netns 里写 300 条路由。
	w, werr := newRouteWriter()
	if werr != nil {
		rep.Incident.RoutesBeforeErr = werr.Error()
	}
	if w != nil {
		rep.Incident.RoutesBefore, rep.Incident.RoutesBeforeErr = w.writeMany(300, 0)
		if rep.Incident.RoutesBeforeErr != "" && rep.Incident.RoutesBefore > 0 {
			rep.Incident.RoutesBeforeErr = ""
		}
	}

	// 启动服务：收敛能力。
	svc, err := service.New(service.Options{
		Config: service.Config{Whitelist: o.Whitelist, RingCap: 16},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "启动收敛失败：%v\n", err)
		return 1
	}

	// 收敛后的能力视图（逐位读边界集）。
	after, err := capconf.Inspect()
	if err != nil {
		return 1
	}
	rep.After = snap(after)
	rep.Excess = after.Caps.Union().MaskDiff(allow).Count()
	rep.BoundingExcess = after.Bounding.MaskDiff(allow).Count()

	// 事故复现（收敛后）：同样 300 次尝试，应全部被拒。
	if w != nil {
		written, _ := w.writeMany(300, 1)
		w.Close()
		rep.Incident.RoutesAfter = written
		rep.Incident.RoutesAfterDenied = 300 - written
	}

	// 请求负载：每个请求前一次能力校验。
	var rejected atomic.Int64
	var wg sync.WaitGroup
	for wk := 0; wk < o.Workers; wk++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < o.Iterations; i++ {
				if _, err := svc.Handle(service.Request{ID: id<<24 | i}); err != nil {
					rejected.Add(1)
				}
			}
		}(wk)
	}
	wg.Wait()
	st := svc.Stats()
	rep.Requests = int(st.Requests)
	rep.Checks = int(st.Checks)
	rep.Passed = int(st.Passed)
	rep.Rejected = int(st.Rejected) + int(rejected.Load())

	// 延迟：固定直方图，不随采样数增长内存。
	rep.Latency = measureLatency(o.CheckSample, allow)

	// 内存：含以上全部工作造成的峰值。
	rep.Memory = measureMemory()

	b, err := json.Marshal(rep)
	if err != nil {
		return 1
	}
	fmt.Println(string(b))
	return 0
}

// measureLatency 用固定大小直方图统计 Check 耗时。分辨率 50ns，上界
// 100µs，超出计入 overflow（不计入分位，但仍体现在 MaxNs 里）。
func measureLatency(n int, allow cap.Mask) LatencyStats {
	const bucketNs = 50
	const buckets = 2000
	if n <= 0 {
		n = 1
	}
	var hist [buckets]uint32
	var overflow, total uint64
	var maxNs int64
	for i := 0; i < 1000; i++ {
		capconf.Check(allow) // 预热
	}
	for i := 0; i < n; i++ {
		start := time.Now()
		_, _ = capconf.Check(allow)
		d := int64(time.Since(start))
		if d > maxNs {
			maxNs = d
		}
		total += uint64(d)
		if d >= int64(bucketNs)*buckets {
			overflow++
			continue
		}
		hist[d/bucketNs]++
	}
	pick := func(p float64) int64 {
		want := uint64(float64(n) * p)
		if want == 0 {
			want = 1
		}
		var acc uint64
		for i, c := range hist {
			acc += uint64(c)
			if acc >= want {
				return int64(i+1) * bucketNs
			}
		}
		return int64(buckets) * bucketNs
	}
	return LatencyStats{
		Samples:  n,
		MeanNs:   float64(total) / float64(n),
		P50Ns:    pick(0.50),
		P99Ns:    pick(0.99),
		MaxNs:    maxNs,
		Overflow: int(overflow),
		BucketNs: bucketNs,
	}
}

// measureMemory 读 /proc/self/status 的 VmHWM/VmRSS。
func measureMemory() MemoryStats {
	var m MemoryStats
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return m
	}
	for _, line := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(line, "VmHWM:"):
			m.VmHWMKiB = procKiB(line)
		case strings.HasPrefix(line, "VmRSS:"):
			m.VmRSSKiB = procKiB(line)
		}
	}
	peak := m.VmRSSKiB
	if m.VmHWMKiB > peak {
		peak = m.VmHWMKiB
	}
	m.MiB = float64(peak) / 1024
	return m
}

func procKiB(line string) int64 {
	f := strings.Fields(line)
	if len(f) < 2 {
		return 0
	}
	v, _ := strconv.ParseInt(f[1], 10, 64)
	return v
}

// ---- boot-child：一次干净启动，输出能力快照 ----

// bootChildResult 是 boot-child 的输出。
type bootChildResult struct {
	Snapshot string `json:"snapshot"`
	Rejects  int    `json:"rejects"`
	Checks   int    `json:"checks"`
	OK       bool   `json:"ok"`
}

func runBootChild(whitelist string, iters int) int {
	allow, err := cap.Parse(whitelist)
	if err != nil {
		return 2
	}
	svc, err := service.New(service.Options{
		Config: service.Config{Whitelist: whitelist, RingCap: 4},
	})
	if err != nil {
		return 1
	}
	rejects := 0
	for i := 0; i < iters; i++ {
		if _, err := svc.Handle(service.Request{ID: i}); err != nil {
			rejects++
		}
	}
	rc, err := capconf.Inspect()
	if err != nil {
		return 1
	}
	view := fmt.Sprintf("eff=%s prm=%s inh=%s amb=%s bnd=%s",
		rc.Caps.Effective, rc.Caps.Permitted, rc.Caps.Inheritable, rc.Ambient, rc.Bounding)
	ok := rc.Caps.Union().Subset(allow) && rc.Ambient.Subset(allow) &&
		rc.Bounding.Subset(allow) && rc.NoNewPrivs
	b, _ := json.Marshal(bootChildResult{Snapshot: view, Rejects: rejects, Checks: iters, OK: ok})
	fmt.Println(string(b))
	if !ok {
		return 1
	}
	return 0
}

// ---- empty-whitelist：空白名单边界 ----

func runEmptyWhitelist() int {
	before, err := capconf.Inspect()
	if err != nil {
		return 1
	}
	preExcess, _ := capconf.Check(0)
	if _, err := capconf.Apply(capconf.Options{Config: capconf.Default(0)}); err != nil {
		return 1
	}
	after, err := capconf.Inspect()
	if err != nil {
		return 1
	}
	postExcess, postBounding, _ := capconf.CheckStrict(0)
	e := EmptyResult{
		BeforeRetained: before.Caps.Union().Count(),
		Retained:       after.Caps.Union().Count(),
		Effective:      after.Caps.Effective.String(),
		Bounding:       after.Bounding.String(),
		CheckExcess:    preExcess.String(),
		CheckAfter:     (postExcess | postBounding).String(),
	}
	e.NotNoOp = e.BeforeRetained > 0 && preExcess != 0 &&
		e.Retained == 0 && e.Bounding == "" && postExcess|postBounding == 0 &&
		after.NoNewPrivs
	b, _ := json.Marshal(e)
	fmt.Println(string(b))
	if !e.NotNoOp {
		return 1
	}
	return 0
}
