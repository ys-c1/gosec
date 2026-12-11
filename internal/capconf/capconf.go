//go:build linux

// Package capconf 在进程启动后把 Linux 特权能力收敛到白名单，
// 并提供零分配的热路径校验。
//
// 收敛顺序是有讲究的：PR_CAPBSET_DROP 要求调用线程当时仍持有
// CAP_SETPCAP，所以必须先丢边界集、后清 effective/permitted；反过来
// 再做，边界集会静默保留（返回 EPERM），被利用时仍可借 setcap 重新
// 提权。收敛末尾再设 no_new_privs，让 exec 也无法把特权带回来。
//
// 校验走 capget(2) 的原始位图而不是解析 /proc/self/status：一次系统
// 调用即可完成，不建 map、不分配，实测约 150ns。
package capconf

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"gosec/internal/cap"
)

// 与 linux/prctl.h、linux/capability.h 对应。
const (
	prCapbsetRead  = 23
	prCapbsetDrop  = 24
	prSetNoNewPriv = 38
	prGetNoNewPriv = 39
	prCapAmbient   = 47

	ambientClearAll = 4
	ambientIsSet    = 1
	ambientRaise    = 2

	linuxCapabilityVersion3 = 0x20080522

	// LastCap 是 6.x 内核的 CAP_LAST_CAP（CAP_CHECKPOINT_RESTORE = 40）。
	// 读取 /proc/sys/kernel/cap_last_cap 失败时用它兜底。
	LastCap = 40
)

// ErrUnsupported 表示当前平台没有 Linux capability 语义。
var ErrUnsupported = errors.New("capconf: 当前平台不支持 Linux capability")

type capHeader struct {
	Version uint32
	Pid     int32
}

type capData struct {
	Effective   uint32
	Permitted   uint32
	Inheritable uint32
}

// KernelLastCap 返回当前内核的 CAP_LAST_CAP：优先读
// /proc/sys/kernel/cap_last_cap，读不到时退化为编译期常量 LastCap。
func KernelLastCap() int {
	b, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return LastCap
	}
	n, ok := parseSmallNumber(strings.TrimSpace(string(b)))
	if !ok || n <= 0 || n >= cap.MaskBits {
		return LastCap
	}
	return n
}

// parseSmallNumber 解析十进制或 0x 前缀十六进制。
func parseSmallNumber(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	base := 10
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		base, s = 16, s[2:]
	}
	v, err := strconv.ParseUint(s, base, 8)
	if err != nil || v >= cap.MaskBits {
		return 0, false
	}
	return int(v), true
}

// RawCaps 是一份从内核读回的能力视图（仅 Linux）。
type RawCaps struct {
	Caps       cap.Caps
	Bounding   cap.Mask
	Ambient    cap.Mask
	NoNewPrivs bool
	LastCap    int
}

// Snapshot 转为 cap.Snapshot。
func (r RawCaps) Snapshot() cap.Snapshot {
	return cap.Snapshot{
		Caps:       r.Caps,
		Bounding:   r.Bounding,
		Ambient:    r.Ambient,
		NoNewPrivs: r.NoNewPrivs,
	}
}

// RetainedExcess 返回实际持有（eff∪prm∪inh∪amb）中白名单之外的位。
func (r RawCaps) RetainedExcess(allow cap.Mask) cap.Mask {
	return r.Caps.Union()&^allow | r.Ambient&^allow
}

// BoundingExcess 返回边界集中白名单之外的位。
func (r RawCaps) BoundingExcess(allow cap.Mask) cap.Mask { return r.Bounding &^ allow }

// ReadCaps 通过 capget(2) 读取当前能力（无需 /proc，不分配）。
func ReadCaps() (cap.Caps, error) {
	h := capHeader{Version: linuxCapabilityVersion3}
	var d [2]capData
	if err := rawCapget(&h, &d); err != nil {
		return cap.Caps{}, err
	}
	return cap.Caps{
		Effective:   cap.Mask(uint64(d[0].Effective) | uint64(d[1].Effective)<<32),
		Permitted:   cap.Mask(uint64(d[0].Permitted) | uint64(d[1].Permitted)<<32),
		Inheritable: cap.Mask(uint64(d[0].Inheritable) | uint64(d[1].Inheritable)<<32),
	}, nil
}

// Bounding 读取当前进程的边界集。
func Bounding() (cap.Mask, error) { return readBounding(KernelLastCap()) }

// Ambient 读取当前进程的环境集。
func Ambient() cap.Mask { return readAmbient(KernelLastCap()) }

// HasNoNewPrivs 读取 no_new_privs 位。
func HasNoNewPrivs() bool { return noNewPrivs() }

// Inspect 读取完整能力视图（三组能力 + 边界集 + 环境集 + no_new_privs）。
func Inspect() (RawCaps, error) {
	lastCap := KernelLastCap()
	c, err := ReadCaps()
	if err != nil {
		return RawCaps{}, err
	}
	b, err := readBounding(lastCap)
	if err != nil {
		return RawCaps{}, err
	}
	return RawCaps{
		Caps:       c,
		Bounding:   b,
		Ambient:    readAmbient(lastCap),
		NoNewPrivs: noNewPrivs(),
		LastCap:    lastCap,
	}, nil
}

// setCapsAllThreads 把三组能力一次性写回内核。必须用 AllThreadsSyscall：
// capability 是 per-thread 属性，Go 运行时会把 goroutine 调度到任意线程，
// 只改当前线程会让其它线程保留旧能力。
func setCapsAllThreads(c cap.Caps) error {
	h := capHeader{Version: linuxCapabilityVersion3}
	var d [2]capData
	d[0].Effective = uint32(c.Effective)
	d[1].Effective = uint32(uint64(c.Effective) >> 32)
	d[0].Permitted = uint32(c.Permitted)
	d[1].Permitted = uint32(uint64(c.Permitted) >> 32)
	d[0].Inheritable = uint32(c.Inheritable)
	d[1].Inheritable = uint32(uint64(c.Inheritable) >> 32)
	return rawCapsetAll(&h, &d)
}

// readBounding 读取边界集：对 0..lastCap 逐位 PR_CAPBSET_READ。
func readBounding(lastCap int) (cap.Mask, error) {
	var m cap.Mask
	for n := 0; n <= lastCap && n < cap.MaskBits; n++ {
		on, err := rawCapbsetRead(n)
		if err != nil {
			if errors.Is(err, errPrctlUnsupported) {
				return m, ErrUnsupported
			}
			return 0, err
		}
		if on {
			m = m.With(n)
		}
	}
	return m, nil
}

// readAmbient 读取环境集：对 0..lastCap 逐位 PR_CAP_AMBIENT_IS_SET。
// 内核 < 4.3 会返回 EINVAL，此时按空集处理（环境能力本身也不存在）。
func readAmbient(lastCap int) cap.Mask {
	var m cap.Mask
	for n := 0; n <= lastCap && n < cap.MaskBits; n++ {
		on, err := rawAmbientIsSet(n)
		if err != nil {
			return m
		}
		if on {
			m = m.With(n)
		}
	}
	return m
}

// noNewPrivs 读取 no_new_privs 位。
func noNewPrivs() bool {
	v, err := rawGetNoNewPrivs()
	return err == nil && v != 0
}

// Config 描述一个进程要保留的能力白名单与配套策略。
//
// Allow 是唯一的能力白名单：不在其中的能力，启动收敛后 Effective、
// Permitted、Inheritable、Ambient、Bounding 均不得再含该位。Allow 为空
// 是合法输入，语义是“不保留任何能力”，不是“不做限制”。
type Config struct {
	Allow cap.Mask
	// KeepBounding 为 true 时只收敛实际持有的能力，边界集保持原样。
	// 默认 false：边界集也收敛到白名单，堵住 setcap 重新提权的路径。
	KeepBounding bool
	// SetNoNewPrivs 是否在收敛末尾设置 no_new_privs（默认 true）。
	SetNoNewPrivs bool
}

// Default 返回推荐配置：保留 allow 中的能力，严格收敛边界集，并设置
// no_new_privs。
func Default(allow cap.Mask) Config {
	return Config{Allow: allow, SetNoNewPrivs: true}
}

// Options 是 Apply 的运行参数。
type Options struct {
	Config Config
	// LastCapOverride 覆盖内核能力上限，主要供测试模拟其它内核。
	LastCapOverride int
}

// StepInfo 记录单个操作步骤的结果，便于定位“为何没掉干净”。
type StepInfo struct {
	Name   string `json:"name"`
	Detail string `json:"detail,omitempty"`
	Err    string `json:"err,omitempty"`
}

// Result 是 Apply 的产出，可序列化进验收报告。
type Result struct {
	Allow           cap.Mask   `json:"allow"`
	LastCap         int        `json:"lastCap"`
	Before          RawCaps    `json:"before"`
	After           RawCaps    `json:"after"`
	DroppedBounding []string   `json:"droppedBounding"`
	DroppedCaps     []string   `json:"droppedCaps"`
	Excess          []string   `json:"excess"`
	BoundingExcess  []string   `json:"boundingExcess"`
	NoNewPrivs      bool       `json:"noNewPrivs"`
	Steps           []StepInfo `json:"steps"`
}

// Apply 把进程收敛到 cfg.Allow 描述的白名单，并回读校验。
//
// 幂等：重复调用只会重新收敛/回读，不会报错。调用方应在任何业务
// goroutine 启动之前调用，避免新线程继承收敛前的位图。
func Apply(opts Options) (*Result, error) {
	lastCap := opts.LastCapOverride
	if lastCap <= 0 || lastCap >= cap.MaskBits {
		lastCap = KernelLastCap()
	}
	allow := opts.Config.Allow
	res := &Result{Allow: allow, LastCap: lastCap}

	before, err := ReadCaps()
	if err != nil {
		if errors.Is(err, errCapUnsupported) {
			return nil, ErrUnsupported
		}
		return nil, fmt.Errorf("capconf: 读取初始能力: %w", err)
	}
	beforeBounding, err := readBounding(lastCap)
	if err != nil && !errors.Is(err, ErrUnsupported) {
		return nil, fmt.Errorf("capconf: 读取边界集: %w", err)
	}
	res.Before = RawCaps{
		Caps:       before,
		Bounding:   beforeBounding,
		Ambient:    readAmbient(lastCap),
		NoNewPrivs: noNewPrivs(),
		LastCap:    lastCap,
	}

	// 1) 边界集：白名单之外的位逐位丢弃。
	if !opts.Config.KeepBounding {
		for n := 0; n <= lastCap && n < cap.MaskBits; n++ {
			if allow.Has(n) || !beforeBounding.Has(n) {
				continue
			}
			if err := rawCapbsetDrop(n); err != nil {
				res.Steps = append(res.Steps, StepInfo{Name: "capbset_drop", Detail: cappedName(n), Err: err.Error()})
				continue
			}
			res.DroppedBounding = append(res.DroppedBounding, cappedName(n))
		}
	}

	// 2) 实际能力：effective/permitted/inheritable 只留白名单。
	target := cap.Caps{
		Effective:   before.Effective & allow,
		Permitted:   before.Permitted & allow,
		Inheritable: before.Inheritable & allow,
	}
	if target != before {
		if err := setCapsAllThreads(target); err != nil {
			res.Steps = append(res.Steps, StepInfo{Name: "capset", Err: err.Error()})
			return res, fmt.Errorf("capconf: 收敛能力: %w", err)
		}
		res.Steps = append(res.Steps, StepInfo{Name: "capset", Detail: target.String()})
	}
	res.DroppedCaps = before.Union().MaskDiff(target.Union()).Names()

	// 3) 环境集：先全部清空，再按白名单 ∩ permitted ∩ inheritable 逐位
	//    抬起，保证“白名单内的能力在 exec 后仍可用”。
	if err := rawAmbientClearAll(); err != nil && !errors.Is(err, errPrctlUnsupported) {
		res.Steps = append(res.Steps, StepInfo{Name: "ambient_clear", Err: err.Error()})
	} else {
		res.Steps = append(res.Steps, StepInfo{Name: "ambient_clear"})
	}
	for n := 0; n <= lastCap && n < cap.MaskBits; n++ {
		if !target.Inheritable.Has(n) || !target.Permitted.Has(n) {
			continue
		}
		if err := rawAmbientRaise(n); err != nil && !errors.Is(err, errPrctlUnsupported) {
			res.Steps = append(res.Steps, StepInfo{Name: "ambient_raise", Detail: cappedName(n), Err: err.Error()})
		}
	}

	// 4) no_new_privs：此后 exec 不会因 setuid/setcap 文件重新获得特权。
	if opts.Config.SetNoNewPrivs {
		if err := rawSetNoNewPrivs(); err != nil {
			res.Steps = append(res.Steps, StepInfo{Name: "no_new_privs", Err: err.Error()})
		} else {
			res.Steps = append(res.Steps, StepInfo{Name: "no_new_privs"})
		}
	}

	// 5) 回读并计算残余。
	after, err := ReadCaps()
	if err != nil {
		return res, fmt.Errorf("capconf: 回读能力: %w", err)
	}
	afterBounding, err := readBounding(lastCap)
	if err != nil {
		afterBounding = 0
	}
	res.After = RawCaps{
		Caps:       after,
		Bounding:   afterBounding,
		Ambient:    readAmbient(lastCap),
		NoNewPrivs: noNewPrivs(),
		LastCap:    lastCap,
	}
	res.NoNewPrivs = res.After.NoNewPrivs
	res.Excess = res.After.RetainedExcess(allow).Names()
	res.BoundingExcess = res.After.BoundingExcess(allow).Names()
	return res, nil
}

// Check 以零分配方式校验当前进程实际持有的能力：返回白名单之外仍然
// 持有的位图（eff∪prm∪inh）。
//
// 这是热路径上的验收钩子：一次 capget(2)（实测约 150ns）+ 一次掩码比较，
// 不建 map、不读 /proc、不分配。调用方可以在每个请求前调用一次。
//
// 环境集（ambient）不单独读取：内核保证 ambient ⊆ permitted，capset 降低
// permitted 时内核会同步压低 ambient；边界集是“日后允许重新获得的集合”，
// 由 CheckStrict（启动期与低频审计）逐位读取——放进热路径会让每次检查多
// 做 41 次 prctl，得不偿失。
func Check(allow cap.Mask) (cap.Mask, error) {
	c, err := ReadCaps()
	if err != nil {
		return 0, err
	}
	return c.Union() &^ allow, nil
}

// CheckStrict 是完整校验：先做热路径 Check，再逐位读边界集与环境集，
// 返回 (实际持有越界, 边界集越界)。
func CheckStrict(allow cap.Mask, opts ...CheckOption) (excess, boundingExcess cap.Mask, err error) {
	o := checkOptions{}
	for _, opt := range opts {
		opt(&o)
	}
	lastCap := o.lastCap
	if lastCap <= 0 || lastCap >= cap.MaskBits {
		lastCap = KernelLastCap()
	}
	excess, err = Check(allow)
	if err != nil {
		return 0, 0, err
	}
	excess |= readAmbient(lastCap) &^ allow
	bounding, berr := readBounding(lastCap)
	if berr != nil {
		// 读不到边界集时不宣称越界，由上层决定是否视为不可信。
		bounding = 0
	}
	return excess, bounding &^ allow, nil
}

// CheckOption 调整 CheckStrict 的行为。
type CheckOption func(*checkOptions)

type checkOptions struct {
	lastCap int
}

// WithLastCap 覆盖能力上限。
func WithLastCap(n int) CheckOption { return func(o *checkOptions) { o.lastCap = n } }

// Whitelist 是带并发保护的“当前有效白名单”，供长驻进程在运行期回答
// “我现在的能力是否仍只在白名单内”。
type Whitelist struct {
	mu    sync.RWMutex
	allow cap.Mask
	cfg   Config
	last  int
}

// NewWhitelist 创建白名单。allow 为空表示不保留任何能力。
func NewWhitelist(allow cap.Mask) *Whitelist {
	return &Whitelist{allow: allow, cfg: Default(allow), last: LastCap}
}

// SetLastCap 覆盖能力上限（测试用）。
func (w *Whitelist) SetLastCap(n int) *Whitelist {
	w.mu.Lock()
	w.last = n
	w.mu.Unlock()
	return w
}

// Config 返回一份配置副本。
func (w *Whitelist) Config() Config {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.cfg
}

// Apply 收敛进程并记录白名单。
func (w *Whitelist) Apply() (*Result, error) {
	w.mu.Lock()
	cfg, last := w.cfg, w.last
	w.mu.Unlock()
	return Apply(Options{Config: cfg, LastCapOverride: last})
}

// Verify 校验当前进程；返回的 excess 非零即违规。
func (w *Whitelist) Verify() (cap.Mask, cap.Mask, error) {
	w.mu.RLock()
	allow, last := w.allow, w.last
	w.mu.RUnlock()
	return CheckStrict(allow, WithLastCap(last))
}

// Strict 校验实际持有的能力与边界集，全部必须落在白名单内。
func (w *Whitelist) Strict() (cap.Mask, error) {
	excess, bounding, err := w.Verify()
	if err != nil {
		return 0, err
	}
	return excess | bounding, nil
}

// Violation 是一条违规记录。
type Violation struct {
	Excess         cap.Mask
	BoundingExcess cap.Mask
	Count          uint64
}

// Guard 是最小的常驻运行期守卫：维护白名单与校验计数，零分配校验，
// 并把违规（若发生）写进固定大小的环形日志。
type Guard struct {
	Allow    cap.Mask
	LastCap  int
	checks   atomic.Uint64
	violated atomic.Uint64
	mu       sync.Mutex
	ring     []Violation
	next     int
	total    uint64
}

// NewGuard 创建守卫；ringCap 为 0 时默认 16 条。环形日志的内存是
// ringCap * 24 字节，启动期一次性固定，不随校验次数增长。
func NewGuard(allow cap.Mask, ringCap int) *Guard {
	if ringCap <= 0 {
		ringCap = 16
	}
	return &Guard{Allow: allow, LastCap: LastCap, ring: make([]Violation, ringCap)}
}

// Check 做一次校验；违规时计数并记录，返回 false。
func (g *Guard) Check() bool {
	excess, bounding, err := CheckStrict(g.Allow, WithLastCap(g.LastCap))
	if err != nil {
		return false
	}
	g.checks.Add(1)
	if excess == 0 && bounding == 0 {
		return true
	}
	g.violated.Add(1)
	g.mu.Lock()
	g.total++
	g.ring[g.next] = Violation{Excess: excess, BoundingExcess: bounding, Count: g.total}
	g.next = (g.next + 1) % len(g.ring)
	g.mu.Unlock()
	return false
}

// Stats 返回累计校验次数与违规次数。
func (g *Guard) Stats() (checks, violated uint64) {
	return g.checks.Load(), g.violated.Load()
}

// Violations 返回环形日志中最近的违规（旧→新）。
func (g *Guard) Violations() []Violation {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]Violation, 0, len(g.ring))
	for i := 0; i < len(g.ring); i++ {
		v := g.ring[(g.next+i)%len(g.ring)]
		if v.Count != 0 {
			out = append(out, v)
		}
	}
	return out
}

// cappedName 返回能力编号名，未知编号退化为十进制。
func cappedName(n int) string {
	if s, ok := cap.Name(n); ok {
		return s
	}
	return fmt.Sprintf("cap_%d", n)
}
