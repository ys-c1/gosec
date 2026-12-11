// Package firewall 做规则匹配顺序与默认策略。
//
// 骨架原有 Decide/Shadows 保留原语义；新增 Table 编译索引、Forwarder
// 转发路径与并发命中计数，解决 300 条规则只有 12 条生效、连接走错容器、
// 匹配耗时与内存超预算、空表退化、并发计数对不上等问题。
package firewall

// Rule 是一条规则。
//
// Port/Proto/Drop 是骨架原有字段，Decide 仍按表内顺序返回首条
// (Port, Proto) 精确匹配的 Drop。ID 是规则在表内的稳定编号（0 表示
// 编译时按顺序补编号），Container 是命中转发规则后去往的目标容器。
type Rule struct {
	Port      int
	Proto     string
	Drop      bool
	ID        int
	Container string
}

// Decide 返回是否丢弃：先命中先决。
//
// 匹配口径与 Table 一致：协议名按 NormalizeProto 归一化（去空白、转小写），
// 所以连接侧传 "TCP"、规则表里是 "tcp" 也能命中；端口仍为精确整数比较。
// 签名与“首条同键规则决定、未命中返回 def”的语义保持不变。
func Decide(rs []Rule, port int, proto string, def bool) bool {
	p := NormalizeProto(proto)
	for _, r := range rs {
		if r.Port == port && NormalizeProto(r.Proto) == p {
			return r.Drop
		}
	}
	return def
}

// Shadows 返回被前面规则完全覆盖的规则数。
// 键改用结构化 Key（协议归一化 + 整数端口），与 Table 的索引口径一致，
// 不再用 Proto+":"+itoa(Port) 拼字符串——旧写法对负端口会得到空串，
// 让所有负端口互相碰撞，且 "TCP" 与 "tcp" 被当成不同键。
func Shadows(rs []Rule) int {
	seen := map[Key]bool{}
	n := 0
	for _, r := range rs {
		key := r.Key()
		if seen[key] {
			n++
		}
		seen[key] = true
	}
	return n
}
