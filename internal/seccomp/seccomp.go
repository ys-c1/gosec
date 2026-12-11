// Package seccomp 做系统调用过滤判定。
package seccomp

// Rule 是一条过滤规则。
type Rule struct {
	Call   string
	Allow  bool
	Errno  int
}

// Index 按调用名建索引。
func Index(rs []Rule) map[string]Rule {
	out := map[string]Rule{}
	for _, r := range rs {
		out[r.Call] = r
	}
	return out
}

// Decide 返回是否允许，未命中按默认策略。
func Decide(idx map[string]Rule, call string, defaultAllow bool) (bool, int) {
	if r, ok := idx[call]; ok {
		return r.Allow, r.Errno
	}
	return defaultAllow, 0
}
