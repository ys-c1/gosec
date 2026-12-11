// Package devaccess 做设备访问控制。
//
// 安全模型是默认拒绝的白名单：规则在 Compile 期编译成不可变 Policy，
// 判定走 map 索引、零分配；Policy 并发只读安全，换规则通过 Enforcer
// 原子替换。主次设备号支持闭区间与通配，块/字符设备分别授权。
package devaccess

import (
	"errors"
	"fmt"
	"math"
)

// Kind 区分块设备、字符设备；Any 表示规则对两类设备都生效。
type Kind uint8

const (
	// Block 是块设备（磁盘、分区等）。
	Block Kind = iota
	// Char 是字符设备（tty、null、随机源等）。
	Char
	// Any 表示规则不限定设备类型。
	Any
)

// MajorAny / MinorAny 是通配主/次设备号。
const (
	MajorAny = -1
	MinorAny = -1
)

// 次设备号在 Linux 上不超过 20 位，通配规则归一化到这个上界，
// 让热路径里不需要为通配单独分支。
const minorMax = math.MaxInt32

// ErrDenied 在打开白名单外设备时由 Enforcer.Open 返回。
var ErrDenied = errors.New("设备访问被白名单拒绝")

// Rule 是精确匹配的旧版规则，保留用于兼容。
// 新代码请使用 RangeRule 配 Compile，避免把默认策略散落在每个调用点。
type Rule struct {
	Major int
	Minor int
	Allow bool
}

// Decide 是旧版线性判定，保留用于兼容。
// 注意默认值由调用方给出：误传 true 就是“未命中默认放行”，
// 安全场景应使用 Compile 得到的默认拒绝 Policy。
func Decide(rs []Rule, major, minor int, def bool) bool {
	for _, r := range rs {
		if r.Major == major && r.Minor == minor {
			return r.Allow
		}
	}
	return def
}

// RangeRule 是设备区间规则，主次设备号均为闭区间。
// MinorLo == MinorAny 时 MinorHi 也必须为 MinorAny，表示次设备号通配；
// Major == MajorAny 表示主设备号通配。
type RangeRule struct {
	Kind    Kind
	Major   int
	MinorLo int
	MinorHi int
	Allow   bool
}

type rangeEntry struct {
	kind             Kind
	minorLo, minorHi int
	allow            bool
}

// Policy 是编译后的不可变白名单。编译后字段只读，
// 多个 goroutine 可同时调用 Decide；要换规则就重新 Compile 后整体替换。
// 判定按规则书写顺序首条命中，主次设备号均为闭区间匹配。
type Policy struct {
	defaultAllow bool
	// byMajor 收具体主设备号下的区间/通配规则，保持编译期顺序做首条命中。
	byMajor map[int][]rangeEntry
	// anyMajor 收主设备号通配规则，最后兜底。
	anyMajor []rangeEntry
}

// Compile 编译规则，返回默认拒绝的白名单 Policy。
// 规则重叠时首条生效；主设备号通配规则排在具体主设备号规则之后兜底。
func Compile(rs []RangeRule) (*Policy, error) {
	p := &Policy{
		defaultAllow: false, // 白名单的底线：未命中一律拒绝
		byMajor:      make(map[int][]rangeEntry),
	}
	for i, r := range rs {
		switch r.Kind {
		case Block, Char, Any:
		default:
			return nil, fmt.Errorf("devaccess: 规则 %d 设备类型非法: %d", i, r.Kind)
		}
		if r.Major != MajorAny && r.Major < 0 {
			return nil, fmt.Errorf("devaccess: 规则 %d 主设备号非法: %d", i, r.Major)
		}
		lo, hi, err := normalizeMinor(i, r)
		if err != nil {
			return nil, err
		}
		entry := rangeEntry{kind: r.Kind, minorLo: lo, minorHi: hi, allow: r.Allow}
		if r.Major == MajorAny {
			p.anyMajor = append(p.anyMajor, entry)
		} else {
			p.byMajor[r.Major] = append(p.byMajor[r.Major], entry)
		}
	}
	return p, nil
}

func normalizeMinor(i int, r RangeRule) (int, int, error) {
	if r.MinorLo == MinorAny {
		if r.MinorHi != MinorAny {
			return 0, 0, fmt.Errorf("devaccess: 规则 %d 次设备号通配必须两端同时为 MinorAny", i)
		}
		return 0, minorMax, nil
	}
	if r.MinorLo < 0 || r.MinorHi < r.MinorLo {
		return 0, 0, fmt.Errorf("devaccess: 规则 %d 次设备号区间非法: [%d,%d]", i, r.MinorLo, r.MinorHi)
	}
	return r.MinorLo, r.MinorHi, nil
}

// Decide 返回设备是否允许访问。非法输入失败即关闭，直接拒绝。
func (p *Policy) Decide(kind Kind, major, minor int) bool {
	if major < 0 || minor < 0 || (kind != Block && kind != Char) {
		return false
	}
	if hit := matchRanges(p.byMajor[major], kind, minor); hit != nil {
		return hit.allow
	}
	if hit := matchRanges(p.anyMajor, kind, minor); hit != nil {
		return hit.allow
	}
	return p.defaultAllow
}

func matchRanges(es []rangeEntry, kind Kind, minor int) *rangeEntry {
	for i := range es {
		e := &es[i]
		if (e.kind == Any || e.kind == kind) && e.minorLo <= minor && minor <= e.minorHi {
			return e
		}
	}
	return nil
}
