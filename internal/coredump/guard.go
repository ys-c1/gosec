package coredump

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"
)

// ErrUnsupported 表示当前平台没有可用的内核转储开关。
// 此时 Guard 仍可给出策略判定，但 Arm 无法落地内核侧封堵。
var ErrUnsupported = errors.New("coredump: 当前平台不支持核心转储控制")

// ErrNotArmed 表示在 Arm 之前调用了需要内核侧封堵的操作。
var ErrNotArmed = errors.New("coredump: Guard 尚未 Arm")

// Reason 说明一次判定的依据。
type Reason uint8

const (
	// ReasonAllowed 表示策略允许转储。
	ReasonAllowed Reason = iota
	// ReasonSensitive 表示进程持有密钥材料，必须拒绝转储。
	ReasonSensitive
	// ReasonDisabled 表示应用显式关闭了转储。
	ReasonDisabled
	// ReasonDirUnwritable 表示转储目录不可写，失败即关闭。
	ReasonDirUnwritable
)

// String 返回便于日志阅读的原因名。
func (r Reason) String() string {
	switch r {
	case ReasonAllowed:
		return "allowed"
	case ReasonSensitive:
		return "sensitive-process"
	case ReasonDisabled:
		return "dumping-disabled"
	case ReasonDirUnwritable:
		return "dump-dir-unwritable"
	default:
		return "unknown"
	}
}

// Decision 是一次转储判定的结果。它是不可变值，可安全复制。
//
// Revision 随每次策略更新单调递增，配合 Dump/Reason 构成一个
// 完整快照：并发调用方不会看到“新规则的一半 + 旧规则的一半”。
type Decision struct {
	Dump     bool
	Reason   Reason
	Revision uint64
}

// String 返回便于日志阅读的判定描述。
func (d Decision) String() string {
	verb := "allow"
	if !d.Dump {
		verb = "deny"
	}
	return fmt.Sprintf("%s(%s) rev=%d", verb, d.Reason, d.Revision)
}

// Config 是 Guard 的输入策略。
type Config struct {
	// DumpEnabled 是应用层是否希望开启核心转储。
	DumpEnabled bool
	// Sensitive 表示进程当前持有密钥/凭据等敏感材料。
	// 该字段优先级最高：无论其它字段如何配置都不允许转储。
	Sensitive bool
	// Dir 是期望的转储目录。空字符串表示沿用系统 core_pattern，
	// 此时不做可写性探测。目录不可写时判定为拒绝（失败即关闭）。
	Dir string
	// CoreFilter 是允许转储时写入的 coredump_filter 掩码；
	// 0 表示沿用系统当前值。敏感进程始终写 0，与这里无关。
	CoreFilter uint64
}

// FromPolicy 把旧的 Policy 映射成 Guard 配置。
func FromPolicy(p Policy) Config {
	return Config{
		DumpEnabled: p.Enabled,
		Sensitive:   p.ContainsSecret,
		Dir:         p.Path,
	}
}

// Stats 是只增不减的判定计数。
type Stats struct {
	Decisions uint64
	Allowed   uint64
	Denied    uint64
}

// guardState 是发布给判定热路径的不可变快照。
// 发布后只读，所有字段在 build 时一次算好。
type guardState struct {
	cfg         Config
	decision    Decision
	dirWritable bool
}

// Guard 是常驻的转储执行器。
//
// 判定路径只做一次 atomic.Pointer 加载，无锁、无分配；
// Update/Arm/Disarm 通过写锁串行化，不阻塞并发判定。
// 敏感进程应在启动早期调用 Arm，让内核侧封堵先于任何密钥加载生效。
type Guard struct {
	state atomic.Pointer[guardState]

	// writeMu 串行化策略更新，保证 Revision 与发布顺序一致。
	writeMu sync.Mutex
	// applyMu 串行化内核开关的设置与恢复。
	applyMu sync.Mutex

	armed  atomic.Bool
	base   baseline
	baseOK bool
	// filterTouched 记录本 Guard 是否改写过 coredump_filter；
	// 没改写过就不该在 Disarm 时写回，避免对只读环境做无谓的写入。
	filterTouched bool

	decisions atomic.Uint64
	allowed   atomic.Uint64
	denied    atomic.Uint64

	rev uint64 // 受 writeMu 保护
}

// New 创建 Guard，完成首次目录探测与策略编译，但不修改进程状态。
// 需要真正阻止转储的敏感进程应紧接着调用 Arm。
func New(cfg Config) *Guard {
	g := &Guard{rev: 1}
	st := g.build(cfg)
	st.decision.Revision = g.rev
	g.state.Store(st)
	return g
}

// build 编译一份不可变快照。目录探测只在需要写转储时进行：
// 敏感进程的判定与目录无关，但 DirWritable 仍如实报告探测结果，
// 避免日志里出现“目录可写”的误导信息。探测不进入热路径。
func (g *Guard) build(cfg Config) *guardState {
	dirWritable := true
	if cfg.Dir != "" {
		dirWritable = probeDir(cfg.Dir)
	}
	return &guardState{
		cfg:         cfg,
		decision:    decisionFor(cfg, dirWritable),
		dirWritable: dirWritable,
	}
}

// decisionFor 是纯函数形式的策略核心，优先级为：
// 敏感 > 显式关闭 > 目录不可写 > 允许。
func decisionFor(cfg Config, dirWritable bool) Decision {
	switch {
	case cfg.Sensitive:
		return Decision{Dump: false, Reason: ReasonSensitive}
	case !cfg.DumpEnabled:
		return Decision{Dump: false, Reason: ReasonDisabled}
	case !dirWritable:
		return Decision{Dump: false, Reason: ReasonDirUnwritable}
	default:
		return Decision{Dump: true, Reason: ReasonAllowed}
	}
}

// Decide 返回当前策略下的判定。热路径保证 O(1) 且零分配。
func (g *Guard) Decide() Decision {
	st := g.state.Load()
	d := st.decision
	g.decisions.Add(1)
	if d.Dump {
		g.allowed.Add(1)
	} else {
		g.denied.Add(1)
	}
	return d
}

// Allows 是 Decide 的布尔简写。
func (g *Guard) Allows() bool { return g.Decide().Dump }

// Config 返回当前策略的副本。
func (g *Guard) Config() Config { return g.state.Load().cfg }

// Snapshot 原子地返回当前策略与判定，两者属于同一份快照。
func (g *Guard) Snapshot() (Config, Decision) {
	st := g.state.Load()
	return st.cfg, st.decision
}

// DirWritable 报告最近一次探测得到的转储目录可写性。
func (g *Guard) DirWritable() bool { return g.state.Load().dirWritable }

// Revision 返回当前快照的修订号，从 1 开始单调递增。
func (g *Guard) Revision() uint64 { return g.state.Load().decision.Revision }

// Stats 返回累计判定计数。
func (g *Guard) Stats() Stats {
	return Stats{
		Decisions: g.decisions.Load(),
		Allowed:   g.allowed.Load(),
		Denied:    g.denied.Load(),
	}
}

// Update 原子替换策略，并在已 Arm 时同步内核开关。
// Revision 单调递增；并发判定要么看到旧快照，要么看到新快照。
func (g *Guard) Update(cfg Config) error {
	g.writeMu.Lock()
	defer g.writeMu.Unlock()

	st := g.build(cfg)
	g.rev++
	st.decision.Revision = g.rev
	g.state.Store(st)

	if !g.armed.Load() {
		return nil
	}
	return g.applyCurrent()
}

// Refresh 重新探测当前目录并重算策略。
// 典型场景：转储目录从可写变为不可写（或反之）后立即收敛策略。
func (g *Guard) Refresh() error { return g.Update(g.Config()) }

// Arm 按当前策略落地内核侧开关。
//
// 拒绝转储时：RLIMIT_CORE 软限置 0、PR_SET_DUMPABLE 置 0、
// coredump_filter 置 0（纵深防御，即使限额被改也只剩 ELF 头）；
// 允许转储时：恢复 Arm 之前捕获的限额与 dumpable，不改变调用方
// 原本就关闭的转储（基线为 0 时不会偷偷打开）。
func (g *Guard) Arm() error {
	g.applyMu.Lock()
	defer g.applyMu.Unlock()

	if !g.baseOK {
		b, err := captureBaseline()
		if err != nil {
			return fmt.Errorf("coredump: 捕获转储基线失败: %w", err)
		}
		g.base, g.baseOK = b, true
	}
	wrote, err := applyDecision(g.state.Load(), g.base)
	g.filterTouched = g.filterTouched || wrote
	if err != nil {
		return err
	}
	g.armed.Store(true)
	return nil
}

// applyCurrent 在持有 applyMu 的前提下应用当前快照。
func (g *Guard) applyCurrent() error {
	g.applyMu.Lock()
	defer g.applyMu.Unlock()
	wrote, err := applyDecision(g.state.Load(), g.base)
	g.filterTouched = g.filterTouched || wrote
	return err
}

// Disarm 恢复 Arm 之前的内核状态。敏感进程不应在加载密钥后调用。
func (g *Guard) Disarm() error {
	g.applyMu.Lock()
	defer g.applyMu.Unlock()
	if !g.armed.Load() {
		return nil
	}
	if !g.baseOK {
		return errors.New("coredump: 未捕获基线，无法恢复")
	}
	if err := restoreBaseline(g.base, g.filterTouched); err != nil {
		return err
	}
	g.armed.Store(false)
	g.filterTouched = false
	return nil
}

// Armed 报告内核开关当前是否由 Guard 管理。
func (g *Guard) Armed() bool { return g.armed.Load() }

// Enforce 把内核侧封堵与策略判定绑定成一次不可跳过的检查，
// 供“持有密钥”这类关键路径在继续之前调用：
//
//   - 策略拒绝转储时，若内核开关未落地（未 Arm 或 Arm 失败），
//     返回错误而不是只返回一个 bool——密钥加载不应依赖调用方自觉；
//   - 策略允许转储时只返回 nil，不做额外内核操作。
//
// 敏感进程的标准用法是 New → Arm → Enforce，任何一步失败都不加载密钥。
func (g *Guard) Enforce() error {
	d := g.Decide()
	if d.Dump {
		return nil
	}
	if !g.armed.Load() {
		return ErrNotArmed
	}
	st, err := KernelState()
	if err != nil {
		return fmt.Errorf("coredump: 读取内核状态失败: %w", err)
	}
	if !st.CoreDumpBlocked() {
		return fmt.Errorf("coredump: 内核仍可转储（%s），拒绝继续", st)
	}
	return nil
}

// RetainedBytes 返回 Guard 常驻内存的确定性估计，用于容量断言。
// 不计 goroutine 栈等运行时开销；本模块的常驻数据是 O(1)。
func (g *Guard) RetainedBytes() int64 {
	st := g.state.Load()
	n := int64(unsafe.Sizeof(Guard{})) + int64(unsafe.Sizeof(guardState{}))
	n += int64(len(st.cfg.Dir))
	return n
}

// probeDir 用一次真实的创建/删除探测目录可写性。
// 只看 mode 位不够：只读挂载、ACL、容器挂载都会让“看起来可写”的目录失败。
func probeDir(dir string) bool {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return false
	}
	// 目录对当前用户可写是必要条件，先廉价地挡掉明显不可写的目录，
	// 避免在只读目录上反复撞内核错误。
	if fi.Mode().Perm()&0o200 == 0 && os.Geteuid() != 0 {
		return false
	}
	f, err := os.CreateTemp(dir, ".coredump-probe-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

// Wipe 清零敏感字节并阻止编译器把写回优化掉。
// 转储被关闭后，内存中的明文仍应尽早消失，缩短可被转储/换出的窗口。
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}
