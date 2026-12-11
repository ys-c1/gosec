package ptrace

import (
	"sync/atomic"
)

// Creds 是一次调试附加中双方进程的凭据，对应 Linux 上
// /proc/<pid>/status 里的 Uid/Gid/CapEff 与进程 PID。
//
// 判定边界以有效 UID 为主键：同一用户的调试器附加该用户的目标进程时，
// 两者的 PID 几乎必然不同——“同用户、不同进程”是必须放行的正常边界，
// 绝不能把 PID 相等当成附加前提，也不能把“同一台机器”当成同一用户。
type Creds struct {
	// UID 有效用户 ID（effective UID），附加判定的身份边界。
	UID int
	// GID 有效组 ID，仅用于凭据记录与后续组扩展判断。
	GID int
	// PID 进程 ID；只用于审计与祖先关系判断，不参与 UID 等值判定。
	PID int
	// CapSysPtrace 表示调用方是否持有 CAP_SYS_PTRACE。
	CapSysPtrace bool
}

// SameUser 报告两个凭据是否属于同一个有效用户。
// 刻意只比较 UID：同 UID 不同 PID 正是调试附加的标准场景。
func (c Creds) SameUser(other Creds) bool { return c.UID == other.UID }

// Mode 是附加限制的策略档位。
type Mode uint8

const (
	// ModeSameUser 是修复后应使用的默认档位，语义与骨架 Permit 完全一致：
	// 策略开启时，调用方与目标有效 UID 相同（允许跨 PID），
	// 或调用方持有 CAP_SYS_PTRACE，即允许附加；
	// 同机但不同 UID 的任意用户一律拒绝。
	ModeSameUser Mode = iota

	// ModeCapOnly 是最严格的常规档位（对应 Yama ptrace_scope=2）：
	// 只有持有 CAP_SYS_PTRACE 的调用方可以附加。
	ModeCapOnly

	// ModeParent 在 UID 凭据检查之外再要求祖先关系（对应 Yama ptrace_scope=1）：
	// 特权调用方放行；否则必须同 UID 且调用方是目标的祖先进程。
	ModeParent

	// ModeDenyAll 关闭一切调试附加（对应 Yama ptrace_scope=3）。
	ModeDenyAll

	// ModeSameHostLegacy 是本次工单里“配错”的旧配置：
	// 判定只隐含“双方在同一台主机上”，完全不校验 UID，
	// 于是任意同机用户都能附加到持钥进程。
	// 仅用于漏洞复现、前后对照与回归测试，生产策略不得使用。
	ModeSameHostLegacy
)

// Config 是 Gate 的不可变策略配置。Gate 运行期间不修改 Config，
// 因此同一份请求在任意并发观测下都得到同一个判定。
type Config struct {
	// Enabled 是策略总开关；false 时失败关闭，所有附加一律拒绝。
	Enabled bool
	// Mode 是具体档位。
	Mode Mode
}

// DefaultConfig 返回修复后的正确配置：策略开启 + 同 UID 边界。
func DefaultConfig() Config { return Config{Enabled: true, Mode: ModeSameUser} }

// MisconfiguredConfig 复现工单中的错误配置：策略看似开启，
// 实际档位退化为“同机即可”，跨用户附加全部放行。
func MisconfiguredConfig() Config { return Config{Enabled: true, Mode: ModeSameHostLegacy} }

// Reason 是判定结论的机器可读原因，便于审计与测试断言。
type Reason uint8

const (
	// ReasonAllowSameUID 因同有效 UID（跨 PID）放行。
	ReasonAllowSameUID Reason = iota + 1
	// ReasonAllowCap 因持有 CAP_SYS_PTRACE 放行。
	ReasonAllowCap
	// ReasonAllowParent 因同 UID 且为祖先进程放行（ModeParent）。
	ReasonAllowParent
	// ReasonAllowSameHostLegacy 错误档位下仅凭同机身份放行（漏洞基线）。
	ReasonAllowSameHostLegacy

	// ReasonDenyPolicyDisabled 策略关闭或处于 ModeDenyAll。
	ReasonDenyPolicyDisabled
	// ReasonDenyDifferentUID 同机但有效 UID 不同，且无特权。
	ReasonDenyDifferentUID
	// ReasonDenyMissingCap ModeCapOnly 下调用方没有 CAP_SYS_PTRACE。
	ReasonDenyMissingCap
	// ReasonDenyNotAncestor ModeParent 下同 UID 但调用方不是祖先。
	ReasonDenyNotAncestor
)

// String 返回稳定的原因代码，适合日志与报告。
func (r Reason) String() string {
	switch r {
	case ReasonAllowSameUID:
		return "allow-same-uid"
	case ReasonAllowCap:
		return "allow-cap-sys-ptrace"
	case ReasonAllowParent:
		return "allow-same-uid-parent"
	case ReasonAllowSameHostLegacy:
		return "allow-same-host-legacy-misconfig"
	case ReasonDenyPolicyDisabled:
		return "deny-policy-disabled"
	case ReasonDenyDifferentUID:
		return "deny-different-uid"
	case ReasonDenyMissingCap:
		return "deny-missing-cap-sys-ptrace"
	case ReasonDenyNotAncestor:
		return "deny-not-ancestor"
	default:
		return "unknown-reason"
	}
}

// Decision 是一次附加判定的不可变结果，值类型、零堆分配。
type Decision struct {
	Allow  bool
	Reason Reason
}

// AttachRequest 描述一次调试附加请求。
type AttachRequest struct {
	// Caller 是发起附加的调试进程凭据。
	Caller Creds
	// Target 是被附加的目标进程凭据（如持有密钥的进程）。
	Target Creds
	// Ancestor 仅在 ModeParent 下使用：Caller 是否为 Target 的祖先进程。
	Ancestor bool
}

// decide 是纯判定函数：不读时钟、不分配、不加锁、不产生副作用，
// 因而可以安全地被任意多个 goroutine 并发调用，结果只取决于配置与请求。
func decide(cfg Config, req AttachRequest) Decision {
	if !cfg.Enabled || cfg.Mode == ModeDenyAll {
		return Decision{Allow: false, Reason: ReasonDenyPolicyDisabled}
	}

	caller, target := req.Caller, req.Target

	switch cfg.Mode {
	case ModeSameHostLegacy:
		// 错误配置的本质：把“同机”当成授权依据。真实系统里所有本地进程
		// 都满足这一条，因此跨用户攻击被全部放行。
		return Decision{Allow: true, Reason: ReasonAllowSameHostLegacy}

	case ModeCapOnly:
		if caller.CapSysPtrace {
			return Decision{Allow: true, Reason: ReasonAllowCap}
		}
		return Decision{Allow: false, Reason: ReasonDenyMissingCap}

	case ModeParent:
		// 与内核 Yama=1 的检查顺序一致：先看特权，再看 UID 凭据与祖先关系。
		if caller.CapSysPtrace {
			return Decision{Allow: true, Reason: ReasonAllowCap}
		}
		if caller.UID != target.UID {
			return Decision{Allow: false, Reason: ReasonDenyDifferentUID}
		}
		if req.Ancestor {
			return Decision{Allow: true, Reason: ReasonAllowParent}
		}
		return Decision{Allow: false, Reason: ReasonDenyNotAncestor}

	case ModeSameUser:
		// 正确的凭据边界：特权或同有效 UID；PID 不参与比较。
		if caller.CapSysPtrace {
			return Decision{Allow: true, Reason: ReasonAllowCap}
		}
		if caller.UID == target.UID {
			return Decision{Allow: true, Reason: ReasonAllowSameUID}
		}
		return Decision{Allow: false, Reason: ReasonDenyDifferentUID}

	default:
		// 未知档位失败关闭，绝不默认放行。
		return Decision{Allow: false, Reason: ReasonDenyPolicyDisabled}
	}
}

// DecisionForScope 把骨架既有的 Scope 三元组映射为新执行层的判定，
// 保证修复后的 Gate 与原始 Permit 谓词语义逐组合一致：
//
//	Permit(Scope{Allowed, SameUID, Priv}) ==
//	  DecisionForScope(Scope{...}).Allow
func DecisionForScope(s Scope) Decision {
	if !s.Allowed {
		return Decision{Allow: false, Reason: ReasonDenyPolicyDisabled}
	}
	if s.Priv {
		return Decision{Allow: true, Reason: ReasonAllowCap}
	}
	if s.SameUID {
		return Decision{Allow: true, Reason: ReasonAllowSameUID}
	}
	return Decision{Allow: false, Reason: ReasonDenyDifferentUID}
}

// Gate 是常驻的附加限制执行器。
//
// 判定热路径（Decide）是纯函数，无锁、零分配；Authorize 在判定之外
// 用原子计数器记录观测值，计数器不影响判定结果。Gate 可被多 goroutine
// 并发使用；配置在构造后不可变，并发观测到的判定天然一致。
type Gate struct {
	cfg     Config
	checks  atomic.Uint64
	allowed atomic.Uint64
	denied  atomic.Uint64
}

// NewGate 用给定配置创建执行器。
func NewGate(cfg Config) *Gate { return &Gate{cfg: cfg} }

// Config 返回当前不可变策略配置。
func (g *Gate) Config() Config { return g.cfg }

// Decide 只做判定、不计数，供高频探测、基准与并发一致性校验使用。
func (g *Gate) Decide(req AttachRequest) Decision { return decide(g.cfg, req) }

// Authorize 执行判定并累计检查/放行/拒绝计数，是真实附加入口应调用的方法。
func (g *Gate) Authorize(req AttachRequest) Decision {
	d := g.Decide(req)
	g.checks.Add(1)
	if d.Allow {
		g.allowed.Add(1)
	} else {
		g.denied.Add(1)
	}
	return d
}

// Counters 返回累计判定次数与放行/拒绝次数。
func (g *Gate) Counters() (checks, allowed, denied uint64) {
	return g.checks.Load(), g.allowed.Load(), g.denied.Load()
}
