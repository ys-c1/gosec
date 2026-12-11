// 重启战役：以真实子进程方式反复启动 cmd/layout（与题述“同一进程重启
// 1200 次”同构），采集每次的布局、端到端启动耗时、常驻内存，并执行
// 全部验收闸门。campaign 驱动既可被 cmd/layoutcampaign 使用，也可被
// 验收测试直接调用。
package aslr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CampaignSchema / ChildSchema 是产物与子进程报文的 schema 标识。
const (
	CampaignSchema = "gosec-aslr-campaign/v1"
	ChildSchema    = "gosec-layout-child/v1"
)

// ChildReport 是 cmd/layout 每次启动输出的信封。
type ChildReport struct {
	Schema    string `json:"schema"`
	PID       int    `json:"pid"`
	StartupNS int64  `json:"startup_ns"` // 子进程 main 首行到输出完成的自测量
	RSSKB     int64  `json:"rss_kb"`     // 输出前 VmRSS（当前常驻）
	HWMKB     int64  `json:"hwm_kb"`     // VmHWM（内核维护的峰值常驻）
	MaxRSSKB  int64  `json:"maxrss_kb"`  // getrusage 峰值（旁证）
	Layout    Layout `json:"layout"`
}

// Observation 是一次重启的验收观测（父进程侧计时 + 子进程报文 + 一致性复核）。
type Observation struct {
	Index         int     `json:"index"`
	PID           int     `json:"pid"`
	WallMS        float64 `json:"wall_ms"`         // 父进程 fork/exec→读到完整输出
	StartOffsetMS float64 `json:"start_offset_ms"` // 相对阶段起点
	StartupNS     int64   `json:"startup_ns,omitempty"`
	RSSKB         int64   `json:"rss_kb"`
	HWMKB         int64   `json:"hwm_kb"`
	MaxRSSKB      int64   `json:"maxrss_kb"`
	Seed          uint64  `json:"seed"`
	SeedMode      string  `json:"seed_mode"`
	Fingerprint   string  `json:"fingerprint"`
	PlanKey       string  `json:"plan_key"` // 纯几何基址键（不含种子）
	Bucket        int     `json:"bucket"`
	HotBase       uint64  `json:"hot_base"`
	Color         uint64  `json:"color"`
	FingerprintOK bool    `json:"fingerprint_ok"` // 子进程自报指纹可重算验证
	ReconstructOK bool    `json:"reconstruct_ok"` // 用种子重生成与观测布局一致
	Layout        *Layout `json:"layout,omitempty"`
	StderrTail    string  `json:"stderr_tail,omitempty"`
	Error         string  `json:"error,omitempty"`
}

// LatencyStats 是启动耗时分布。
type LatencyStats struct {
	MinMS  float64 `json:"min_ms"`
	P50MS  float64 `json:"p50_ms"`
	P95MS  float64 `json:"p95_ms"`
	P99MS  float64 `json:"p99_ms"`
	MaxMS  float64 `json:"max_ms"`
	MeanMS float64 `json:"mean_ms"`
}

// RSSStats 是常驻内存统计（KiB）。
type RSSStats struct {
	CurrentMaxKB  int64   `json:"current_max_kb"` // 各次 VmRSS 最大值
	CurrentMeanKB float64 `json:"current_mean_kb"`
	HWMMaxKB      int64   `json:"hwm_max_kb"`  // 各次 VmHWM 最大值（验收闸门依据）
	PeakMaxKB     int64   `json:"peak_max_kb"` // getrusage ru_maxrss 最大值（旁证）
}

// Limits 是验收阈值（与题目口径一一对应）。
type Limits struct {
	LatencyMS              float64 `json:"latency_ms"`               // 单次启动上限 20ms
	RSSKB                  int64   `json:"rss_kb"`                   // 常驻上限 8MiB
	UniformMinP            float64 `json:"uniform_min_p"`            // 卡方 p 下限
	UniformMaxZ            float64 `json:"uniform_max_z"`            // 单桶最大 z
	FixedConcentrationMax  float64 `json:"fixed_concentration_max"`  // 固定种子阶段允许的浓度（=1）
	RandomConcentrationMax float64 `json:"random_concentration_max"` // 随机阶段最大色份额上限
}

// DefaultLimits 返回题目验收阈值。
func DefaultLimits() Limits {
	return Limits{
		LatencyMS:              LatencyLimitMS,
		RSSKB:                  RSSLimitKB,
		UniformMinP:            1e-4,
		UniformMaxZ:            5,
		FixedConcentrationMax:  1.0,
		RandomConcentrationMax: 0.05,
	}
}

// GateReport 是一组布尔闸门与失败原因。
type GateReport struct {
	Pass     bool              `json:"pass"`
	Checks   map[string]bool   `json:"checks"`
	Details  map[string]string `json:"details,omitempty"`
	Failures []string          `json:"failures,omitempty"`
}

// PhaseConfig 描述一个战役阶段。
type PhaseConfig struct {
	Name          string
	Bin           string
	N             int
	Concurrency   int
	FixedSeed     *uint64 // nil = 每次随机种子；非 nil = 全部使用该固定种子
	Timeout       time.Duration
	IncludeLayout bool
	Limits        Limits
	// LatencyLimitMS 为该阶段单独的启动耗时闸门；0 表示用 Limits.LatencyMS（20ms）。
	// 并发波在共享机器上存在调度争用，使用更宽的争用上限，但其验收口径是互异与一致。
	LatencyLimitMS float64
	// DistributionGate 表示是否对该阶段执行 32 桶卡方均匀性与色浓度闸门。
	// 仅 1200 次顺序重启的分布阶段启用；小样本并发波只统计、不判定均匀。
	DistributionGate bool
}

// PhaseReport 是一个阶段（随机 1200 / 固定 1200 / 并发波）的完整结果。
type PhaseReport struct {
	Schema             string             `json:"schema"`
	Name               string             `json:"name"`
	StartedAt          time.Time          `json:"started_at"`
	FinishedAt         time.Time          `json:"finished_at"`
	Bin                string             `json:"bin"`
	N                  int                `json:"n"`
	Concurrency        int                `json:"concurrency"`
	FixedSeed          *uint64            `json:"fixed_seed,omitempty"`
	RandomSeed         bool               `json:"random_seed"`
	DistributionGated  bool               `json:"distribution_gated"`
	MaxInflight        int64              `json:"max_inflight"`
	Observations       []Observation      `json:"observations"`
	OKLaunches         int                `json:"ok_launches"`
	UniqueFingerprints int                `json:"unique_fingerprints"`
	UniquePlanKeys     int                `json:"unique_plan_keys"`
	UniqueSeeds        int                `json:"unique_seeds"`
	AllDistinct        bool               `json:"all_distinct"`
	AllPlansDistinct   bool               `json:"all_plans_distinct"`
	AllIdentical       bool               `json:"all_identical"`
	AllConsistent      bool               `json:"all_consistent"`
	Latency            LatencyStats       `json:"latency_ms"`
	RSS                RSSStats           `json:"rss_kb"`
	Buckets            []int64            `json:"buckets"`
	Uniform            UniformVerdict     `json:"uniform"`
	Concentration      ColorConcentration `json:"concentration"`
	Gate               GateReport         `json:"gate"`
}

// HostInfo 记录执行战役的主机环境，便于报告复核。
type HostInfo struct {
	GOOS      string `json:"goos"`
	GOARCH    string `json:"goarch"`
	CPUs      int    `json:"cpus"`
	GoVersion string `json:"go_version"`
	Hostname  string `json:"hostname"`
}

// FullConfig 描述完整三阶段战役。
type FullConfig struct {
	Bin         string
	RandomN     int
	FixedN      int
	ConcurrentN int
	Concurrency int
	FixedSeed   uint64
	Timeout     time.Duration
	Limits      Limits
}

// FullReport 是三阶段总报告。
type FullReport struct {
	Schema      string       `json:"schema"`
	GeneratedAt time.Time    `json:"generated_at"`
	Host        HostInfo     `json:"host"`
	Bin         string       `json:"bin"`
	Limits      Limits       `json:"limits"`
	Random      *PhaseReport `json:"random_restarts,omitempty"`
	Fixed       *PhaseReport `json:"fixed_seed_restarts,omitempty"`
	Concurrent  *PhaseReport `json:"concurrent_launches,omitempty"`
	Pass        bool         `json:"pass"`
	Failures    []string     `json:"failures,omitempty"`
}

// RunPhase 执行一个重启阶段并完成聚合与闸门判定。
func RunPhase(ctx context.Context, cfg PhaseConfig) (*PhaseReport, error) {
	if cfg.Bin == "" {
		return nil, errors.New("aslr: 未指定 layout 子进程二进制路径")
	}
	if cfg.N <= 0 {
		return nil, fmt.Errorf("aslr: 阶段 %s 的 N 必须为正: %d", cfg.Name, cfg.N)
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 1
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Minute
	}
	lim := cfg.Limits
	if lim.LatencyMS == 0 {
		lim = DefaultLimits()
	}
	if _, err := os.Stat(cfg.Bin); err != nil {
		return nil, fmt.Errorf("aslr: layout 二进制不可用 %s: %w（请先 go build -o %s ./cmd/layout）", cfg.Bin, err, cfg.Bin)
	}

	started := time.Now()
	rep := &PhaseReport{
		Schema:            CampaignSchema,
		Name:              cfg.Name,
		StartedAt:         started,
		Bin:               cfg.Bin,
		N:                 cfg.N,
		Concurrency:       cfg.Concurrency,
		RandomSeed:        cfg.FixedSeed == nil,
		DistributionGated: cfg.DistributionGate,
		Buckets:           make([]int64, DefaultOptions().Buckets),
	}
	if cfg.FixedSeed != nil {
		fs := *cfg.FixedSeed
		rep.FixedSeed = &fs
	}

	runCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	obs := make([]Observation, cfg.N)
	sem := make(chan struct{}, cfg.Concurrency)
	var wg sync.WaitGroup
	var inflight, maxInflight int64
	for i := 0; i < cfg.N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cur := atomic.AddInt64(&inflight, 1)
			for {
				old := atomic.LoadInt64(&maxInflight)
				if cur <= old || atomic.CompareAndSwapInt64(&maxInflight, old, cur) {
					break
				}
			}
			defer atomic.AddInt64(&inflight, -1)
			obs[i] = launchOne(runCtx, cfg, i, started)
		}(i)
	}
	wg.Wait()
	rep.MaxInflight = atomic.LoadInt64(&maxInflight)
	rep.Observations = obs
	rep.FinishedAt = time.Now()

	aggregate(rep, lim)
	rep.Gate = evaluateGate(rep, cfg, lim)
	return rep, nil
}

func launchOne(ctx context.Context, cfg PhaseConfig, i int, phaseStart time.Time) Observation {
	o := Observation{Index: i}
	seedArg := "random"
	if cfg.FixedSeed != nil {
		seedArg = fmt.Sprintf("0x%016x", *cfg.FixedSeed)
	}
	cmd := exec.CommandContext(ctx, cfg.Bin, "-seed", seedArg)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	o.StartOffsetMS = float64(start.Sub(phaseStart).Microseconds()) / 1000.0
	runErr := cmd.Run()
	o.WallMS = float64(time.Since(start).Microseconds()) / 1000.0

	if runErr != nil {
		o.Error = fmt.Sprintf("启动子进程失败: %v", runErr)
		o.StderrTail = tailString(stderr.String(), 500)
		return o
	}
	var cr ChildReport
	if err := json.Unmarshal(stdout.Bytes(), &cr); err != nil {
		o.Error = fmt.Sprintf("解析子进程 JSON 失败: %v；stdout=%s", err, tailString(stdout.String(), 300))
		o.StderrTail = tailString(stderr.String(), 500)
		return o
	}
	o.PID = cr.PID
	o.StartupNS = cr.StartupNS
	o.RSSKB = cr.RSSKB
	o.HWMKB = cr.HWMKB
	o.MaxRSSKB = cr.MaxRSSKB
	o.Seed = cr.Layout.Seed
	o.SeedMode = cr.Layout.Mode
	o.Fingerprint = cr.Layout.Fingerprint
	o.PlanKey = cr.Layout.PlanKey()
	o.Bucket = cr.Layout.Bucket
	hot := cr.Layout.HotRegion()
	o.HotBase = hot.Base
	o.Color = hot.Color
	o.FingerprintOK = cr.Layout.VerifyFingerprint()

	// 跨进程读到的布局必须能由其种子按同一默认选项重建，且指纹/基址计划一致。
	if recon, err := Generate(cr.Layout.Seed, cr.Layout.Mode, DefaultOptions()); err == nil {
		o.ReconstructOK = recon.Fingerprint == cr.Layout.Fingerprint && recon.EqualBasePlan(&cr.Layout)
	}
	if cfg.IncludeLayout {
		l := cr.Layout.Clone()
		o.Layout = l
	}
	return o
}

func aggregate(rep *PhaseReport, lim Limits) {
	fps := make(map[string]struct{})
	planKeys := make(map[string]struct{})
	seeds := make(map[uint64]struct{})
	colors := make([]uint64, 0, rep.N)
	lat := make([]float64, 0, rep.N)
	var rssSum float64
	var rssN int64
	for _, o := range rep.Observations {
		if o.Error != "" {
			continue
		}
		rep.OKLaunches++
		if o.Fingerprint != "" {
			fps[o.Fingerprint] = struct{}{}
		}
		if o.PlanKey != "" {
			planKeys[o.PlanKey] = struct{}{}
		}
		seeds[o.Seed] = struct{}{}
		lat = append(lat, o.WallMS)
		if o.Bucket >= 0 && o.Bucket < len(rep.Buckets) {
			rep.Buckets[o.Bucket]++
		}
		colors = append(colors, o.Color)
		if o.RSSKB > rep.RSS.CurrentMaxKB {
			rep.RSS.CurrentMaxKB = o.RSSKB
		}
		if o.HWMKB > rep.RSS.HWMMaxKB {
			rep.RSS.HWMMaxKB = o.HWMKB
		}
		if o.MaxRSSKB > rep.RSS.PeakMaxKB {
			rep.RSS.PeakMaxKB = o.MaxRSSKB
		}
		rssSum += float64(o.RSSKB)
		rssN++
	}
	rep.UniqueFingerprints = len(fps)
	rep.UniquePlanKeys = len(planKeys)
	rep.UniqueSeeds = len(seeds)
	rep.AllPlansDistinct = rep.OKLaunches == rep.N && rep.UniquePlanKeys == rep.N
	rep.AllDistinct = rep.AllPlansDistinct && rep.UniqueFingerprints == rep.N && rep.UniqueSeeds == rep.N
	rep.AllIdentical = rep.OKLaunches == rep.N && rep.UniqueFingerprints == 1 && rep.UniquePlanKeys == 1
	rep.AllConsistent = true
	for _, o := range rep.Observations {
		if o.Error != "" || !o.FingerprintOK || !o.ReconstructOK {
			rep.AllConsistent = false
			break
		}
	}
	if rssN > 0 {
		rep.RSS.CurrentMeanKB = rssSum / float64(rssN)
	}
	rep.Latency = latencyStats(lat)
	rep.Uniform = AssessUniform(rep.Buckets, lim.UniformMinP, lim.UniformMaxZ)
	rep.Concentration = ConcentrateColors(colors, ColorSets, 8)
}

func latencyStats(xs []float64) LatencyStats {
	var s LatencyStats
	if len(xs) == 0 {
		return s
	}
	sorted := append([]float64(nil), xs...)
	sort.Float64s(sorted)
	s.MinMS = sorted[0]
	s.MaxMS = sorted[len(sorted)-1]
	var sum float64
	for _, x := range sorted {
		sum += x
	}
	s.MeanMS = sum / float64(len(sorted))
	s.P50MS = percentile(sorted, 0.50)
	s.P95MS = percentile(sorted, 0.95)
	s.P99MS = percentile(sorted, 0.99)
	return s
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func evaluateGate(rep *PhaseReport, cfg PhaseConfig, lim Limits) GateReport {
	g := GateReport{Checks: map[string]bool{}, Details: map[string]string{}}
	add := func(name string, ok bool, detail string) {
		g.Checks[name] = ok
		g.Details[name] = detail
		if !ok {
			g.Failures = append(g.Failures, fmt.Sprintf("%s: %s", name, detail))
		}
	}

	add("all_launches_succeeded", rep.OKLaunches == rep.N,
		fmt.Sprintf("成功 %d/%d", rep.OKLaunches, rep.N))
	add("all_layout_fingerprints_self_verifiable", rep.AllConsistent,
		"每条观测指纹可重算且种子重建一致")

	latLimit := lim.LatencyMS
	latCheckName := "startup_latency_within_20ms"
	if cfg.LatencyLimitMS > 0 {
		latLimit = cfg.LatencyLimitMS
		if latLimit > lim.LatencyMS {
			latCheckName = "concurrent_startup_contention_bound"
		}
	}
	latOK := rep.Latency.MaxMS <= latLimit
	add(latCheckName, latOK,
		fmt.Sprintf("max=%.3fms p99=%.3fms 上限=%.1fms", rep.Latency.MaxMS, rep.Latency.P99MS, latLimit))

	// 常驻内存闸门以 /proc 的 VmRSS（当前）与 VmHWM（内核高水位）为准；
	// getrusage ru_maxrss 在 WSL2 短生命周期 Go 进程上有记账偏差，仅作旁证展示。
	peakKB := rep.RSS.HWMMaxKB
	peakSrc := "VmHWM"
	if peakKB == 0 {
		peakKB = rep.RSS.PeakMaxKB
		peakSrc = "rusage_maxrss"
	}
	rssOK := rep.RSS.CurrentMaxKB <= lim.RSSKB && peakKB <= lim.RSSKB
	add("resident_memory_within_8mb", rssOK,
		fmt.Sprintf("VmRSS_max=%dKiB %s_max=%dKiB rusage_max=%dKiB 上限=%dKiB",
			rep.RSS.CurrentMaxKB, peakSrc, peakKB, rep.RSS.PeakMaxKB, lim.RSSKB))

	if cfg.FixedSeed != nil {
		add("fixed_seed_boundary_bit_identical", rep.AllIdentical,
			fmt.Sprintf("固定种子 0x%016x 的 %d 次重启：唯一指纹=%d 唯一几何键=%d（均要求 1）",
				*cfg.FixedSeed, rep.N, rep.UniqueFingerprints, rep.UniquePlanKeys))
		deg := rep.Concentration.MaxShare
		add("fixed_boundary_concentration_expected", deg >= lim.FixedConcentrationMax || rep.Concentration.UsedColors == 1,
			fmt.Sprintf("固定阶段色类数=%d 最大份额=%.3f（边界本就应集中于单一布局）", rep.Concentration.UsedColors, deg))
	} else {
		add("layouts_distinct_across_restarts", rep.AllDistinct,
			fmt.Sprintf("唯一几何键 %d/%d，唯一指纹 %d/%d，唯一种子 %d/%d",
				rep.UniquePlanKeys, rep.N, rep.UniqueFingerprints, rep.N, rep.UniqueSeeds, rep.N))
		if cfg.DistributionGate {
			add("distribution_uniform_chi_square", rep.Uniform.OK,
				fmt.Sprintf("χ²=%.2f df=%d p=%.4g maxZ=%.2f 桶计数 min=%d max=%d",
					rep.Uniform.ChiSquare, rep.Uniform.DF, rep.Uniform.PValue, rep.Uniform.MaxZ,
					rep.Uniform.MinCount, rep.Uniform.MaxCount))
			concOK := rep.Concentration.MaxShare <= lim.RandomConcentrationMax
			add("cache_color_spread_no_concentration", concOK,
				fmt.Sprintf("色类 %d/%d，最拥挤份额=%.4f 上限=%.2f",
					rep.Concentration.UsedColors, rep.Concentration.ColorSets, rep.Concentration.MaxShare, lim.RandomConcentrationMax))
		}
	}

	g.Pass = true
	for _, ok := range g.Checks {
		if !ok {
			g.Pass = false
			break
		}
	}
	return g
}

// RunFull 顺序执行随机 1200、固定种子 1200、并发波三个阶段并汇总。
// 任一阶段失败则总报告 Pass=false。
func RunFull(ctx context.Context, cfg FullConfig) (*FullReport, error) {
	if cfg.Limits.LatencyMS == 0 {
		cfg.Limits = DefaultLimits()
	}
	if cfg.FixedSeed == 0 {
		cfg.FixedSeed = FixedBoundarySeed
	}
	host := HostInfo{
		GOOS:      runtime.GOOS,
		GOARCH:    runtime.GOARCH,
		CPUs:      runtime.NumCPU(),
		GoVersion: runtime.Version(),
	}
	if h, err := os.Hostname(); err == nil {
		host.Hostname = h
	}
	full := &FullReport{
		Schema:      CampaignSchema,
		GeneratedAt: time.Now(),
		Host:        host,
		Bin:         cfg.Bin,
		Limits:      cfg.Limits,
	}
	addFail := func(phase string, g GateReport) {
		for _, f := range g.Failures {
			full.Failures = append(full.Failures, phase+": "+f)
		}
	}
	if cfg.RandomN > 0 {
		rep, err := RunPhase(ctx, PhaseConfig{
			Name: "random-restarts", Bin: cfg.Bin, N: cfg.RandomN, Concurrency: 1,
			IncludeLayout: true, Limits: cfg.Limits, DistributionGate: true,
		})
		if err != nil {
			return nil, fmt.Errorf("随机重启阶段失败: %w", err)
		}
		full.Random = rep
		addFail("random-1200", rep.Gate)
	}
	if cfg.FixedN > 0 {
		seed := cfg.FixedSeed
		rep, err := RunPhase(ctx, PhaseConfig{
			Name: "fixed-seed-boundary", Bin: cfg.Bin, N: cfg.FixedN, Concurrency: 1,
			FixedSeed: &seed, IncludeLayout: true, Limits: cfg.Limits,
		})
		if err != nil {
			return nil, fmt.Errorf("固定种子边界阶段失败: %w", err)
		}
		full.Fixed = rep
		addFail("fixed-seed-1200", rep.Gate)
	}
	if cfg.ConcurrentN > 0 {
		conc := cfg.Concurrency
		if conc <= 0 {
			conc = cfg.ConcurrentN
		}
		rep, err := RunPhase(ctx, PhaseConfig{
			Name: "concurrent-launches", Bin: cfg.Bin, N: cfg.ConcurrentN, Concurrency: conc,
			IncludeLayout: true, Limits: cfg.Limits, LatencyLimitMS: ConcurrentLatencyLimitMS,
		})
		if err != nil {
			return nil, fmt.Errorf("并发启动阶段失败: %w", err)
		}
		full.Concurrent = rep
		addFail("concurrent", rep.Gate)
	}
	full.Pass = len(full.Failures) == 0
	return full, nil
}

// WriteJSON 把 v 以缩进 JSON 写入 path（自动建目录）。
func WriteJSON(path string, v any) error {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// WriteJSONL 把观测逐行写成 JSONL（原始审计数据）。
func WriteJSONL(path string, obs []Observation) error {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, o := range obs {
		if err := enc.Encode(o); err != nil {
			return err
		}
	}
	return nil
}

func tailString(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return "..." + s[len(s)-n:]
}
