package seccomp

import (
	"errors"
	"sync/atomic"
)

// ErrDenied 在调用命中拒绝规则（或被默认策略拒绝）时返回。
var ErrDenied = errors.New("seccomp: 系统调用被过滤规则拒绝")

// AuditHook 在每次 Check 判定后回调；Enforcer 在不持有任何锁时调用它，
// 实现方必须自行保证并发安全且尽快返回，不能阻塞判定热路径。
type AuditHook func(call string, args []uint64, d Decision)

type auditBox struct{ fn AuditHook }

// Enforcer 是常驻的系统调用过滤执行器：判定路径只读无锁，换规则用原子
// 指针整体替换，因此并发调用看到的始终是某一版完整策略，不会出现新旧
// 两套规则各看一半的撕裂结论。拒绝/放行计数无锁累加。
type Enforcer struct {
	policy  atomic.Pointer[Policy]
	denied  atomic.Uint64
	allowed atomic.Uint64
	audit   atomic.Pointer[auditBox]
}

// NewEnforcer 创建执行器。p 为 nil 时处于失败即关闭状态：所有判定拒绝，
// 直到 Replace 装入有效 Policy。
func NewEnforcer(p *Policy) *Enforcer {
	e := &Enforcer{}
	e.policy.Store(p)
	return e
}

// Check 是容器拦截系统调用时应走的入口：允许返回 nil，
// 拒绝返回包装了判定结果的 DeniedError，同时计数与审计。
func (e *Enforcer) Check(call string, args []uint64) error {
	d := e.evaluate(call, args)
	if d.Allow {
		e.allowed.Add(1)
	} else {
		e.denied.Add(1)
	}
	if b := e.audit.Load(); b != nil {
		b.fn(call, args, d)
	}
	if d.Allow {
		return nil
	}
	return &DeniedError{Call: call, Errno: d.Errno}
}

// Decide 是不带副作用的只读判定，供高频探测使用；无策略时失败关闭。
func (e *Enforcer) Decide(call string, args []uint64) bool {
	return e.evaluate(call, args).Allow
}

// Evaluate 返回完整判定结果且不做任何副作用（不计数、不审计）。
func (e *Enforcer) Evaluate(call string, args []uint64) Decision {
	return e.evaluate(call, args)
}

func (e *Enforcer) evaluate(call string, args []uint64) Decision {
	p := e.policy.Load()
	if p == nil {
		// 失败即关闭：宁可不工作，不可放行。
		return Decision{Allow: false, Errno: ErrnoPermission, Rule: -1}
	}
	return p.Evaluate(call, args)
}

// Replace 原子换策略，对正在并发执行的判定不产生撕裂结果。
func (e *Enforcer) Replace(p *Policy) { e.policy.Store(p) }

// Policy 返回当前策略指针，只读使用，不得修改。
func (e *Enforcer) Policy() *Policy { return e.policy.Load() }

// Denied 返回累计越权（被拒绝）次数。
func (e *Enforcer) Denied() uint64 { return e.denied.Load() }

// Allowed 返回累计放行次数。
func (e *Enforcer) Allowed() uint64 { return e.allowed.Load() }

// SetAuditHook 安装/拆除审计回调，nil 表示关闭审计。
func (e *Enforcer) SetAuditHook(fn AuditHook) {
	if fn == nil {
		e.audit.Store(nil)
		return
	}
	e.audit.Store(&auditBox{fn: fn})
}

// DeniedError 把拒绝原因带给调用方，可用 errors.Is(err, ErrDenied) 判断。
type DeniedError struct {
	Call  string
	Errno int
}

func (d *DeniedError) Error() string {
	return "seccomp: 系统调用 " + d.Call + " 被拒绝"
}

// Is 让 errors.Is(err, ErrDenied) 成立。
func (d *DeniedError) Is(target error) bool { return target == ErrDenied }
