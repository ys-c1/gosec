// Package authfail 做认证失败计数与锁定。
package authfail

import (
	"context"
	"sync"
	"time"
)

// Config 是 Tracker 的配置，时间单位均为毫秒。
type Config struct {
	// Threshold：窗口内累计失败达到该值后，请求开始被延后（必须 >0）。
	Threshold int
	// WindowMs：失败计数窗口。窗口起点之后的失败才计入，窗口外整体清零重计。
	WindowMs int
	// BaseBackoffMs：达到阈值后第 1 次被延后的时长。
	BaseBackoffMs int
	// MaxBackoffMs：退避时长上限，防止指数增长失控。
	MaxBackoffMs int
	// IdleMs：某来源超过该时长没有任何活动即被回收（0 表示不回收）。
	IdleMs int
	// MaxSources：来源数达到该水位时触发一次空闲回收（清扫触发水位，非硬上限）。
	MaxSources int
}

// entry 是单个来源的累计状态。
type entry struct {
	fails    int // 当前窗口内的失败数
	windowAt int // 当前窗口起点（毫秒时间戳）
	lastSeen int // 最近一次活动时间（毫秒时间戳）
}

// Tracker 按来源累计失败次数，并在达到阈值后用定时器做指数退避。
// 所有方法并发安全；等待基于 time.Timer，不做任何自旋。
type Tracker struct {
	cfg Config

	mu      sync.Mutex
	sources map[string]*entry
	// lastSweep 是最近一次全表回收的时间戳，避免同一毫秒内重复 O(n) 扫表。
	lastSweep int

	// nowMs 可在测试中被替换为虚拟时钟；默认取墙上时间。
	nowMs func() int
}

// New 按配置构造 Tracker。非法配置回退到保守默认值，保证不会静默关闭保护。
func New(cfg Config) *Tracker {
	if cfg.Threshold <= 0 {
		cfg.Threshold = 5
	}
	if cfg.WindowMs <= 0 {
		cfg.WindowMs = 60_000
	}
	if cfg.BaseBackoffMs <= 0 {
		cfg.BaseBackoffMs = 100
	}
	if cfg.MaxBackoffMs < cfg.BaseBackoffMs {
		cfg.MaxBackoffMs = cfg.BaseBackoffMs
	}
	return &Tracker{
		cfg:     cfg,
		sources: make(map[string]*entry),
		nowMs:   func() int { return int(time.Now().UnixMilli()) },
	}
}

// withClock 注入虚拟时钟，仅供测试使用。
func (t *Tracker) withClock(now func() int) *Tracker {
	t.nowMs = now
	return t
}

// resetLocked 清空一个来源的窗口计数（调用方持锁）。
func (t *Tracker) resetLocked(e *entry, now int) {
	e.fails = 0
	e.windowAt = now
	e.lastSeen = now
}

// touchLocked 取来源条目，窗口过期则整体清零；必要时触发空闲回收（调用方持锁）。
func (t *Tracker) touchLocked(source string) *entry {
	now := t.nowMs()
	if t.cfg.MaxSources > 0 && len(t.sources) >= t.cfg.MaxSources && now > t.lastSweep {
		t.sweepLocked(now)
	}
	e := t.sources[source]
	if e == nil {
		e = &entry{}
		t.sources[source] = e
	}
	if e.fails > 0 && now-e.windowAt >= t.cfg.WindowMs {
		t.resetLocked(e, now)
	}
	e.lastSeen = now
	return e
}

// backoffMs 计算当前状态下下一次请求需要延后的毫秒数：未达阈值为 0。
// 达到阈值的那一刻（fails == threshold）即延后一个基础档，不提前、不跳过。
func (t *Tracker) backoffMs(fails int) int {
	if fails < t.cfg.Threshold {
		return 0
	}
	step := fails - t.cfg.Threshold // 0,1,2...；阈值边界上为 0，对应基础档
	d := t.cfg.BaseBackoffMs
	for i := 0; i < step; i++ {
		d *= 2
		if d >= t.cfg.MaxBackoffMs {
			return t.cfg.MaxBackoffMs
		}
	}
	return d
}

// RecordFail 记录一次失败并返回该来源在当前窗口内的累计失败数。
// 计数在互斥锁内完成读-改-写，并发下无丢失更新，不会出现停在小值的问题。
func (t *Tracker) RecordFail(source string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.touchLocked(source)
	if e.fails == 0 {
		e.windowAt = t.nowMs()
	}
	e.fails++
	return e.fails
}

// Fails 返回某来源当前窗口内的累计失败数（不存在或窗口已过为 0）。
func (t *Tracker) Fails(source string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowMs()
	e := t.sources[source]
	if e == nil {
		return 0
	}
	if e.fails > 0 && now-e.windowAt >= t.cfg.WindowMs {
		return 0
	}
	return e.fails
}

// DelayMs 返回某来源下一次请求应被延后的毫秒数；0 表示立即放行。
func (t *Tracker) DelayMs(source string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.touchLocked(source)
	return t.backoffMs(e.fails)
}

// Admit 判断当前请求是否需要延后。返回的 delay>0 时调用方应当用 Wait 等待，
// 而不是忙等轮询——这是把单核占用压下去的关键。
func (t *Tracker) Admit(source string) (allow bool, delay time.Duration) {
	d := t.DelayMs(source)
	if d == 0 {
		return true, 0
	}
	return false, time.Duration(d) * time.Millisecond
}

// Wait 阻塞到该来源的退避时长结束或 ctx 结束。内部只依赖定时器，无自旋。
func (t *Tracker) Wait(ctx context.Context, source string) error {
	d := t.DelayMs(source)
	if d == 0 {
		return nil
	}
	timer := time.NewTimer(time.Duration(d) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Sweep 回收超过 IdleMs 未活动的来源，保证常驻内存有界。
func (t *Tracker) Sweep() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sweepLocked(t.nowMs())
}

func (t *Tracker) sweepLocked(now int) int {
	if t.cfg.IdleMs <= 0 {
		return 0
	}
	removed := 0
	for k, e := range t.sources {
		if now-e.lastSeen >= t.cfg.IdleMs {
			delete(t.sources, k)
			removed++
		}
	}
	t.lastSweep = now
	return removed
}

// Sources 返回当前跟踪的来源数量。
func (t *Tracker) Sources() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.sources)
}
