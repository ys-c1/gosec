package entropy

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"sync"
	"time"
)

// 工单叙述中的事故数字。
const (
	TicketConnections = 300 // 事故期间握手失败的连接数（验收要求失败为 0）
	TicketInitialBits = 32  // 启动时熵池只有 32 位
	TicketLowMark     = 128 // 充足阈值（与骨架测试约定一致）
	TicketFillStep    = 32  // 每次注入 32 位：32→64→96→128，末步恰好压到阈值
)

// ScenarioOptions 控制验收回放的规模与时序。零值会被 Default 补齐。
type ScenarioOptions struct {
	// Connections 并发握手连接数（工单为 300）。
	Connections int
	// InitialBits 回放开始时的池水位（工单为 32）。
	InitialBits int
	// LowMark 充足阈值（工单口径为 128）。
	LowMark int
	// FillSteps 熵注入序列；初始水位与各步之和在末步恰好越过/到达阈值。
	FillSteps []int
	// StepDelay 相邻注入之间的间隔，用来真实复现“水位逐步回升”。
	StepDelay time.Duration
	// DecisionIterations 判定耗时实测的整批次数。
	DecisionIterations int
	// GateTimeout 握手阶段的兜底超时，防止实现死锁拖垮验收。
	GateTimeout time.Duration
}

// DefaultScenarioOptions 返回与工单数字一一对应的默认回放参数。
func DefaultScenarioOptions() ScenarioOptions {
	return ScenarioOptions{
		Connections:        TicketConnections,
		InitialBits:        TicketInitialBits,
		LowMark:            TicketLowMark,
		FillSteps:          []int{TicketFillStep, TicketFillStep, TicketFillStep},
		StepDelay:          20 * time.Millisecond,
		DecisionIterations: 1_000_000,
		GateTimeout:        15 * time.Second,
	}
}

func (o *ScenarioOptions) normalize() {
	d := DefaultScenarioOptions()
	if o.Connections <= 0 {
		o.Connections = d.Connections
	}
	if o.LowMark <= 0 {
		o.LowMark = d.LowMark
	}
	if o.InitialBits < 0 {
		o.InitialBits = d.InitialBits
	}
	if len(o.FillSteps) == 0 {
		o.FillSteps = d.FillSteps
	}
	if o.StepDelay < 0 {
		o.StepDelay = d.StepDelay
	}
	if o.DecisionIterations <= 0 {
		o.DecisionIterations = d.DecisionIterations
	}
	if o.GateTimeout <= 0 {
		o.GateTimeout = d.GateTimeout
	}
}

// Check 是一条可逐项核对的验收结论。
type Check struct {
	Name   string
	OK     bool
	Detail string
}

// ScenarioResult 是整轮工单回放的全部证据。
type ScenarioResult struct {
	Opts ScenarioOptions

	Handshakes []*Handshake
	Failures   []string

	Succeeded  int
	Failed     int
	UniqueKeys int

	AllKeys256Bits            bool
	AllGeneratedAfterCrossing bool
	AllWatermarksSufficient   bool

	MinWait time.Duration
	MaxWait time.Duration
	SumWait time.Duration

	Wall      time.Duration
	Crossed   bool
	CrossedAt time.Time
	FinalBits int

	Latency     LatencyStats
	Consistency ConsistencyReport
	Boundary    BoundaryReport

	RSSBytes uint64
	HWMBytes uint64
	MemoryOK bool

	BlockingProbeOK  bool
	BlockingProbeFor time.Duration

	Checks []Check
	OK     bool
}

// RunScenario 复现工单 29009 的完整现场并逐条核对验收口径：
//
//	32 位启动水位 + 128 阈值 → 300 个并发握手在闸门上阻塞等待
//	→ 熵注入按 32/32/32 回升，末步 32+96 恰好等于 128 边界
//	→ 全部握手同时放行、失败为 0、密钥互不相同
//	→ 实测判定耗时、常驻内存、并发水位一致性与等值边界稳定性。
//
// 全过程使用真实的并发原语与 crypto/rand 密钥，只把熵注入节奏
// 压缩到毫秒级（事故中的 90 秒推迟不会被真实等待）。
func RunScenario(ctx context.Context, opts ScenarioOptions) *ScenarioResult {
	if ctx == nil {
		ctx = context.Background()
	}
	opts.normalize()
	res := &ScenarioResult{
		Opts:                      opts,
		AllKeys256Bits:            true,
		AllGeneratedAfterCrossing: true,
		AllWatermarksSufficient:   true,
	}
	wallStart := time.Now()

	pool, err := NewPoolWithBits(opts.InitialBits, opts.LowMark)
	if err != nil {
		res.Failures = append(res.Failures, fmt.Sprintf("构造熵池失败: %v", err))
		res.Checks = append(res.Checks, Check{Name: "熵池构造", OK: false, Detail: err.Error()})
		res.OK = false
		return res
	}
	server := NewHandshakeServer(pool)

	// ---- 300 个连接在同一屏障后并发发起握手 ----
	handshakes := make([]*Handshake, opts.Connections)
	errs := make([]error, opts.Connections)
	barrier := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < opts.Connections; i++ {
		wg.Add(1)
		go func(connID int) {
			defer wg.Done()
			<-barrier
			h, handleErr := server.Handle(ctx, connID)
			if handleErr != nil {
				errs[connID] = handleErr
				return
			}
			handshakes[connID] = h
		}(i)
	}
	close(barrier)

	// ---- 熵源注入器：水位逐步回升，末步恰好压到阈值 ----
	feederDone := make(chan struct{})
	go func() {
		defer close(feederDone)
		for _, step := range opts.FillSteps {
			if opts.StepDelay > 0 {
				time.Sleep(opts.StepDelay)
			}
			pool.AddBits(step)
		}
	}()

	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(opts.GateTimeout):
		res.Failures = append(res.Failures, fmt.Sprintf("握手阶段超过兜底超时 %s", opts.GateTimeout))
	}
	<-feederDone
	res.Wall = time.Since(wallStart)

	// ---- 汇总握手结果 ----
	keyFingerprints := make(map[string]struct{}, opts.Connections)
	if ct, ok := pool.ReachedAt(); ok {
		res.Crossed = true
		res.CrossedAt = ct
	}
	for i, h := range handshakes {
		if errs[i] != nil {
			res.Failed++
			res.Failures = append(res.Failures, fmt.Sprintf("连接 %d: %v", i, errs[i]))
			continue
		}
		if h == nil {
			res.Failed++
			res.Failures = append(res.Failures, fmt.Sprintf("连接 %d: 无握手记录", i))
			continue
		}
		res.Succeeded++
		res.Handshakes = append(res.Handshakes, h)
		keyFingerprints[h.KeyFingerprint] = struct{}{}
		if h.KeyBits != DefaultKeyBytes*8 {
			res.AllKeys256Bits = false
		}
		// 闸门返回后读到的水位必须已达到阈值（原子加载与越线注入
		// 存在 happens-before，这是“放行时水位确实充足”的直接证据）。
		if h.Watermark < opts.LowMark {
			res.AllWatermarksSufficient = false
		}
		if res.MinWait == 0 || h.Waited < res.MinWait {
			res.MinWait = h.Waited
		}
		if h.Waited > res.MaxWait {
			res.MaxWait = h.Waited
		}
		res.SumWait += h.Waited
		if res.Crossed && h.GeneratedAt.Before(res.CrossedAt) {
			res.AllGeneratedAfterCrossing = false
		}
	}
	res.UniqueKeys = len(keyFingerprints)
	res.FinalBits = pool.Bits()

	// ---- 独立的“低水位必须阻塞”探针：25ms 内不得放行 ----
	blockProbe, perr := NewPool(opts.LowMark) // 初始 0 < 阈值
	if perr == nil {
		pctx, pcancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		t0 := time.Now()
		berr := blockProbe.Wait(pctx)
		res.BlockingProbeFor = time.Since(t0)
		res.BlockingProbeOK = errors.Is(berr, context.DeadlineExceeded)
		pcancel()
	}

	// ---- 三项非功能验收：耗时 / 内存 / 并发一致性 / 边界 ----
	res.Latency = MeasureDecisionLatency(opts.DecisionIterations)
	res.Consistency = RunConsistencyProbe(64)
	res.Boundary = RunBoundaryProbe()

	runtime.GC()
	debug.FreeOSMemory()
	if rss, ok := ResidentMemoryBytes(); ok {
		res.RSSBytes = rss
	}
	if hwm, ok := PeakResidentMemoryBytes(); ok {
		res.HWMBytes = hwm
	}
	res.MemoryOK = raceBuild || res.RSSBytes <= MemoryBudgetBytes

	// ---- 逐条形成验收结论 ----
	avgWait := time.Duration(0)
	if res.Succeeded > 0 {
		avgWait = res.SumWait / time.Duration(res.Succeeded)
	}
	blockDetail := fmt.Sprintf(
		"启动水位 %d < 阈值 %d；300 个闸门等待 min=%s avg=%s max=%s；低水位阻塞探针保持 %s 后按超时返回（未放行）",
		opts.InitialBits, opts.LowMark, res.MinWait, avgWait, res.MaxWait, res.BlockingProbeFor)
	res.Checks = append(res.Checks, Check{
		Name:   "水位不足即阻塞",
		OK:     res.BlockingProbeOK && res.MinWait > 0 && res.Failed == 0,
		Detail: blockDetail,
	})

	res.Checks = append(res.Checks, Check{
		Name: "300 个并发握手全部成功、握手失败为 0",
		OK: res.Failed == 0 && res.Succeeded == opts.Connections &&
			res.UniqueKeys == opts.Connections && res.AllKeys256Bits &&
			res.AllGeneratedAfterCrossing && res.AllWatermarksSufficient,
		Detail: fmt.Sprintf("成功=%d/%d 失败=%d 唯一密钥指纹=%d 全部 256 位=%v 密钥均在越线后生成=%v 生成时水位均≥阈值=%v",
			res.Succeeded, opts.Connections, res.Failed, res.UniqueKeys, res.AllKeys256Bits,
			res.AllGeneratedAfterCrossing, res.AllWatermarksSufficient),
	})

	latencyOK := res.Latency.Mean <= DecisionBudget
	if !raceBuild {
		latencyOK = latencyOK && res.Latency.P99 <= DecisionBudget
	}
	res.Checks = append(res.Checks, Check{
		Name: "水位判定耗时 ≤ 0.01 毫秒（10µs）",
		OK:   latencyOK,
		Detail: fmt.Sprintf("逐次均值=%.2f ns/op（样本 %d）整批均值=%.2f ns/op（%d 次）P50=%s P99=%s Max=%s；预算=%s（race 构建=%v）",
			float64(res.Latency.Mean)/float64(time.Nanosecond), res.Latency.SampleN,
			float64(res.Latency.BulkMean)/float64(time.Nanosecond), res.Latency.BulkOps,
			res.Latency.P50, res.Latency.P99, res.Latency.Max, DecisionBudget, raceBuild),
	})

	rssMiB := float64(res.RSSBytes) / (1024 * 1024)
	hwmMiB := float64(res.HWMBytes) / (1024 * 1024)
	res.Checks = append(res.Checks, Check{
		Name: "常驻内存 ≤ 8 MiB",
		OK:   res.MemoryOK,
		Detail: fmt.Sprintf("VmRSS=%.2f MiB VmHWM=%.2f MiB 预算=%.0f MiB（race 构建=%v，race 下只报告不硬判）",
			rssMiB, hwmMiB, float64(MemoryBudgetBytes)/(1024*1024), raceBuild),
	})

	c := res.Consistency
	res.Checks = append(res.Checks, Check{
		Name: "并发读取观测到的水位一致",
		OK:   c.PlateauAllEqual && c.PlateauAllSufficient && c.SequencesMonotonic && c.AllValuesValid,
		Detail: fmt.Sprintf("屏障读者=%d 平台读数=%d 全部相同=%v 充足判定一致=%v；并发采样=%d 读者×%d 次 序列单调=%v 取值合法=%v",
			c.Readers, c.PlateauValue, c.PlateauAllEqual, c.PlateauAllSufficient,
			c.ConcurrentReaders, c.ConcurrentSamples, c.SequencesMonotonic, c.AllValuesValid),
	})

	b := res.Boundary
	boundaryOK := !b.BelowSufficient && b.AtSufficient && b.AboveSufficient && b.OneBitAtMarkOne &&
		b.WaitAtEqualityOK && b.RepeatStable
	res.Checks = append(res.Checks, Check{
		Name: "水位恰好等于阈值边界不退化（Bits==LowMark 判充足）",
		OK:   boundaryOK,
		Detail: fmt.Sprintf("mark=%d：mark-1 充足=%v（期望 false）、等值充足=%v、mark+1 充足=%v；mark=1 等值=%v；等值 Wait=%s；%d 次重复稳定=%v；低水位阻塞 %s",
			b.Mark, b.BelowSufficient, b.AtSufficient, b.AboveSufficient, b.OneBitAtMarkOne,
			b.WaitAtEquality, b.RepeatIterations, b.RepeatStable, b.BelowBlocksFor),
	})

	res.Checks = append(res.Checks, Check{
		Name: "回放总耗时远低于事故中的 90 秒推迟",
		OK:   res.Wall < 5*time.Second,
		Detail: fmt.Sprintf("端到端 Wall=%s（注入节奏压缩为 %dms×%d 步，末步水位=%d 恰好等于阈值 %d）",
			res.Wall, opts.StepDelay.Milliseconds(), len(opts.FillSteps), res.FinalBits, opts.LowMark),
	})

	for _, chk := range res.Checks {
		if !chk.OK {
			res.OK = false
			return res
		}
	}
	res.OK = true
	return res
}
