package devaccess

import (
	"sync"
	"sync/atomic"
)

// Decision 是一次判定的审计记录。
type Decision struct {
	Kind  Kind
	Major int
	Minor int
	Allow bool
}

// AuditHook 在每次 Open 判定后回调；Enforcer 不持有任何锁，
// 实现方必须自行保证并发安全且尽快返回，不能阻塞热路径。
type AuditHook func(Decision)

// Enforcer 是常驻的设备访问执行器：只读判定无锁，
// 换策略用原子指针整体替换；拒绝/放行计数无锁累加。
type Enforcer struct {
	policy  atomic.Pointer[Policy]
	denied  atomic.Uint64
	allowed atomic.Uint64

	mu      sync.RWMutex
	auditFn AuditHook
}

// NewEnforcer 创建执行器。p 为 nil 时处于失败即关闭状态，所有判定拒绝，
// 直到 Replace 装入有效 Policy。
func NewEnforcer(p *Policy) *Enforcer {
	e := &Enforcer{}
	e.policy.Store(p)
	return e
}

// Open 模拟设备打开：允许返回 nil，白名单外返回 ErrDenied。
// 与 Decide 不同，它同时负责计数与审计，是容器打开设备时应走的入口。
func (e *Enforcer) Open(kind Kind, major, minor int) error {
	p := e.policy.Load()
	// 策略缺失即失败关闭：宁可不工作，不可放行。
	allow := false
	if p != nil {
		allow = p.Decide(kind, major, minor)
	}
	if allow {
		e.allowed.Add(1)
	} else {
		e.denied.Add(1)
	}
	if fn := e.hook(); fn != nil {
		fn(Decision{Kind: kind, Major: major, Minor: minor, Allow: allow})
	}
	if !allow {
		return ErrDenied
	}
	return nil
}

// Decide 是不带副作用的只读判定，供高频探测使用；
// 无策略时同样失败关闭。
func (e *Enforcer) Decide(kind Kind, major, minor int) bool {
	p := e.policy.Load()
	if p == nil {
		return false
	}
	return p.Decide(kind, major, minor)
}

// Replace 原子换策略，对正在并发执行的判定不产生撕裂结果。
func (e *Enforcer) Replace(p *Policy) { e.policy.Store(p) }

// Policy 返回当前策略指针，只读使用，不得修改。
func (e *Enforcer) Policy() *Policy { return e.policy.Load() }

// Denied 返回累计越权打开次数，稳态下必须恒为 0。
func (e *Enforcer) Denied() uint64 { return e.denied.Load() }

// Allowed 返回累计放行次数。
func (e *Enforcer) Allowed() uint64 { return e.allowed.Load() }

// SetAuditHook 安装/拆除审计回调，nil 表示关闭审计。
func (e *Enforcer) SetAuditHook(fn AuditHook) {
	e.mu.Lock()
	e.auditFn = fn
	e.mu.Unlock()
}

func (e *Enforcer) hook() AuditHook {
	e.mu.RLock()
	fn := e.auditFn
	e.mu.RUnlock()
	return fn
}
