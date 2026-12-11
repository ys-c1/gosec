package firewall

import "strings"

// Key 是规则的结构化匹配键。直接用结构体作 map 键，
// 不把 Proto/Port 拼成字符串，避免分隔符或编码歧义造成的键碰撞。
type Key struct {
	Proto string
	Port  int
}

// NormalizeProto 归一化协议名：去掉首尾空白并转小写。
// 旧路径直接用 r.Proto == proto 比较，"TCP" 与 "tcp" 会被当成两条
// 不同的键，连接侧传入大写时全部失配、落到默认容器。
func NormalizeProto(p string) string {
	return strings.ToLower(strings.TrimSpace(p))
}

// Key 返回规则归一化后的匹配键。
func (r Rule) Key() Key {
	return Key{Proto: NormalizeProto(r.Proto), Port: r.Port}
}

// Action 是一次匹配的裁决类型。
type Action int

const (
	// NoMatch 没有规则命中，由调用方按默认策略处理。
	NoMatch Action = iota
	// Forward 命中转发规则，目标在 Decision.Container。
	Forward
	// DropAction 命中丢弃规则，或默认策略为丢弃且未命中。
	DropAction
)

// Decision 是 Table.Match 对单条连接给出的结论。
type Decision struct {
	Action    Action
	RuleID    int
	Container string
	// Rule 是命中的规则副本；未命中时为零值。
	Rule Rule
}

// Drop 报告结论是否要求丢弃连接。
func (d Decision) Drop() bool { return d.Action == DropAction }
