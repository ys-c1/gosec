package seccomp

import (
	"fmt"
)

// Policy 是编译后的不可变规则表。编译后字段只读，多个 goroutine 可同时
// 调用 Decide；要换规则就重新 Compile 后整体替换（见 Enforcer.Replace）。
//
// 判定顺序：取调用名对应的规则组，按编译期顺序逐条比较参数约束，首条
// 命中即返回；没有规则命中（该调用名无规则，或所有规则的参数约束都不
// 成立）时返回默认策略。默认策略属于 Policy 的一部分，不散落在调用点。
type Policy struct {
	defaultAllow bool
	byCall       map[string][]compiledRule
}

type compiledRule struct {
	allow bool
	errno int
	args  []ArgMatch // 空表示只按名字匹配
	index int        // 原始规则下标，用于 Decision.Rule
}

// Decision 是一次判定的完整结果，值类型，不分配内存。
type Decision struct {
	// Allow 是最终是否放行。
	Allow bool
	// Errno 是拒绝时的 errno；放行时为 0。
	Errno int
	// Matched 表示是否命中了显式规则；false 表示走了默认策略。
	Matched bool
	// Rule 是命中规则在 Compile 入参中的下标；未命中为 -1。
	Rule int
}

// RetainedBytes 返回 Policy 自身结构占用的常驻字节数（不含 map 桶的
// 运行时开销，按偏保守的方式估算），用于常驻内存预算的确定性断言。
func (p *Policy) RetainedBytes() int {
	if p == nil {
		return 0
	}
	const ruleHdr = int64(32) // allow+errno+index+slice 头与对齐
	const argSize = int64(32) // ArgMatch：Index(8)+Op(1)+pad+Value(8)+Mask(8)
	var n int64
	for call, rs := range p.byCall {
		n += int64(len(call))
		n += int64(cap(rs)) * ruleHdr
		for i := range rs {
			n += int64(cap(rs[i].args)) * argSize
		}
	}
	// map 桶开销按 Go runtime hmap/bmap 的保守上界：每槽约 128 字节。
	n += int64(len(p.byCall)) * 128
	return int(n)
}

// Compile 编译规则，返回默认拒绝的 Policy（失败即关闭）。
//
// 编译期校验所有可能让规则“意外放宽”的输入：空调用名、非法 errno、
// 参数下标越界、OpAny 零值、同一规则内重复的参数下标、空掩码或越界掩码。
// 任何一条非法都使整体编译失败，而不是跳过该条继续 —— 跳过等于悄悄放行。
func Compile(rs []Rule) (*Policy, error) {
	p := &Policy{
		defaultAllow: false,
		byCall:       make(map[string][]compiledRule),
	}
	for i, r := range rs {
		if r.Call == "" {
			return nil, fmt.Errorf("seccomp: 规则 %d 调用名为空", i)
		}
		if r.Errno < 0 {
			return nil, fmt.Errorf("seccomp: 规则 %d errno 非法: %d", i, r.Errno)
		}
		cr := compiledRule{allow: r.Allow, errno: normalizeErrno(r), index: i}
		if len(r.Args) > 0 {
			seen := make(map[int]bool, len(r.Args))
			for _, a := range r.Args {
				if a.Index < 0 || a.Index >= MaxArgs {
					return nil, fmt.Errorf("seccomp: 规则 %d 参数下标越界: %d", i, a.Index)
				}
				if seen[a.Index] {
					return nil, fmt.Errorf("seccomp: 规则 %d 参数下标重复: %d", i, a.Index)
				}
				seen[a.Index] = true
				switch a.Op {
				case OpAny:
					return nil, fmt.Errorf("seccomp: 规则 %d 参数 %d 使用了 OpAny；要只按名字匹配请留空 Args", i, a.Index)
				case OpEq, OpNe, OpLt, OpLe, OpGt, OpGe:
				case OpMaskEq:
					if a.Mask == 0 || a.Value&^a.Mask != 0 {
						return nil, fmt.Errorf("seccomp: 规则 %d 参数 %d 的 MaskEq 掩码/取值非法", i, a.Index)
					}
				case OpHasBits, OpNoBits, OpAnyBits:
					if a.Value == 0 {
						return nil, fmt.Errorf("seccomp: 规则 %d 参数 %d 的掩码为空", i, a.Index)
					}
				default:
					return nil, fmt.Errorf("seccomp: 规则 %d 参数 %d 运算非法: %v", i, a.Index, a.Op)
				}
			}
			cr.args = append(cr.args, r.Args...)
		}
		p.byCall[r.Call] = append(p.byCall[r.Call], cr)
	}
	return p, nil
}

func normalizeErrno(r Rule) int {
	if !r.Allow && r.Errno == 0 {
		return ErrnoPermission
	}
	return r.Errno
}

// Decide 返回是否允许及拒绝时的 errno。args 按系统调用实参顺序给出，
// 只传前几个也可以；规则引用了没有给出的下标时该规则不命中。
func (p *Policy) Decide(call string, args []uint64) (bool, int) {
	d := p.Evaluate(call, args)
	return d.Allow, d.Errno
}

// Evaluate 返回完整判定结果：比 Decide 多给出是否命中规则及命中下标，
// 供审计使用。判定路径不分配内存，可并发调用。
func (p *Policy) Evaluate(call string, args []uint64) Decision {
	if p == nil {
		// 失败即关闭：没有策略就不放行。
		return Decision{Allow: false, Errno: ErrnoPermission, Rule: -1}
	}
	if rs, ok := p.byCall[call]; ok {
		for i := range rs {
			r := &rs[i]
			if matchArgs(r.args, args) {
				return Decision{Allow: r.allow, Errno: hitErrno(r), Matched: true, Rule: r.index}
			}
		}
	}
	// 未命中规则：走默认策略。默认拒绝时 Errno 固定 EPERM。
	if p.defaultAllow {
		return Decision{Allow: true, Matched: false, Rule: -1}
	}
	return Decision{Allow: false, Errno: ErrnoPermission, Matched: false, Rule: -1}
}

func hitErrno(r *compiledRule) int {
	if r.allow {
		return 0
	}
	return r.errno
}

// matchArgs 判断参数是否满足全部约束。参数个数不足视为约束不成立；
// args 里多余的参数被忽略（不同架构的调用可能只用到前几个）。
func matchArgs(ms []ArgMatch, args []uint64) bool {
	for i := range ms {
		m := &ms[i]
		if m.Index >= len(args) {
			return false
		}
		v := args[m.Index]
		switch m.Op {
		case OpEq:
			if v != m.Value {
				return false
			}
		case OpNe:
			if v == m.Value {
				return false
			}
		case OpLt:
			if v >= m.Value {
				return false
			}
		case OpLe:
			if v > m.Value {
				return false
			}
		case OpGt:
			if v <= m.Value {
				return false
			}
		case OpGe:
			if v < m.Value {
				return false
			}
		case OpMaskEq:
			if v&m.Mask != m.Value {
				return false
			}
		case OpHasBits:
			if v&m.Value != m.Value {
				return false
			}
		case OpNoBits:
			if v&m.Value != 0 {
				return false
			}
		case OpAnyBits:
			if v&m.Value == 0 {
				return false
			}
		default:
			// 未校验的运算（理论上到不了这里）按不匹配处理，绝不放宽。
			return false
		}
	}
	return true
}
