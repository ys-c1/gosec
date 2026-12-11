// Package seccomp 做系统调用过滤判定。
//
// 安全模型是“调用名 + 参数约束”的规则表：每条规则可约束若干系统调用参数，
// 同一调用名的多条规则按 Compile 输入顺序首条命中；未命中任何规则时按
// 编译期默认策略处理，Compile 默认拒绝（失败即关闭）。
//
// 编译结果是不可变 Policy，判定路径只读、可并发调用且零分配；
// 换规则通过 Enforcer 原子替换，不会出现新旧两套规则各看一半的撕裂结果。
//
// 旧接口 Rule/Index/Decide 只按调用名匹配，保留用于兼容；带参数的调用
// 请使用 Compile 得到的 Policy —— 名字之外不带参数约束的匹配正是
// “带参数的调用一律放行”的根因。
package seccomp

// MaxArgs 是 Linux 系统调用参数个数上限（x86_64 / arm64 均为 6）。
// 参数下标从 0 开始；引用下标 >= MaxArgs 的规则在编译期直接报错。
const MaxArgs = 6

// ErrnoPermission 是默认拒绝时返回的 errno（Linux EPERM）。
const ErrnoPermission = 1

// Op 是参数比较运算。所有比较按 seccomp 语义使用无符号 64 位值。
type Op uint8

const (
	// OpAny 是参数约束的零值。它表示“不约束”，会让规则退化成只按名字匹配，
	// 因此 Compile 明确拒绝它：要按名字匹配请把 Args 留空，避免零值误用
	// 把一条本应限参的规则悄悄放大成放行所有参数。
	OpAny Op = iota
	// OpEq 要求 arg == Value。
	OpEq
	// OpNe 要求 arg != Value。
	OpNe
	// OpLt 要求 arg < Value。
	OpLt
	// OpLe 要求 arg <= Value（含等于，边界不退化为拒绝）。
	OpLe
	// OpGt 要求 arg > Value。
	OpGt
	// OpGe 要求 arg >= Value（含等于）。
	OpGe
	// OpMaskEq 要求 arg & Mask == Value，用于“标志位恰好等于”的语义。
	OpMaskEq
	// OpHasBits 要求 arg & Value == Value，即 Value 的每一位都置位。
	OpHasBits
	// OpNoBits 要求 arg & Value == 0，即 Value 的每一位都未置位。
	OpNoBits
	// OpAnyBits 要求 arg & Value != 0，即 Value 至少有一位被置位；
	// 这是“命中任一禁止标志”的写法。
	OpAnyBits
)

// String 返回运算的可读名字，仅用于错误与文档。
func (o Op) String() string {
	switch o {
	case OpAny:
		return "Any"
	case OpEq:
		return "Eq"
	case OpNe:
		return "Ne"
	case OpLt:
		return "Lt"
	case OpLe:
		return "Le"
	case OpGt:
		return "Gt"
	case OpGe:
		return "Ge"
	case OpMaskEq:
		return "MaskEq"
	case OpHasBits:
		return "HasBits"
	case OpNoBits:
		return "NoBits"
	case OpAnyBits:
		return "AnyBits"
	}
	return "Op(?)"
}

// ArgMatch 约束系统调用的第 Index 个参数（从 0 开始）。
//
// 参数缺失（调用方给出的参数个数不足以覆盖 Index）时该约束不成立，
// 规则继续向后匹配，最终落到默认策略；不会把“没说”当成“满足”。
type ArgMatch struct {
	Index int
	Op    Op
	Value uint64
	Mask  uint64 // 仅 OpMaskEq 使用
}

// Rule 是一条过滤规则。
//
// Call 是裸调用名（如 "mount"），不含参数文本。Args 为空表示只按名字匹配；
// 非空时还要每个参数约束都成立。同一调用名的多条规则按 Compile 输入顺序
// 首条命中，因此“先写拒绝、后写放行”与“先写放行、后写拒绝”语义不同。
type Rule struct {
	Call  string
	Allow bool
	Errno int // 拒绝时返回的 errno；0 表示按 EPERM 处理
	Args  []ArgMatch
}

// Index 按调用名建索引。
//
// Deprecated: 只保留最后一条同名规则，并且丢弃 Args 参数约束；
// 带参数的调用会因为查不到条目而落到默认策略。新代码请使用 Compile。
func Index(rs []Rule) map[string]Rule {
	out := map[string]Rule{}
	for _, r := range rs {
		out[r.Call] = r
	}
	return out
}

// Decide 返回是否允许，未命中按默认策略。
//
// Deprecated: 只看调用名，不匹配参数；安全敏感的判定请使用 Policy.Decide。
func Decide(idx map[string]Rule, call string, defaultAllow bool) (bool, int) {
	if r, ok := idx[call]; ok {
		return r.Allow, r.Errno
	}
	return defaultAllow, 0
}
