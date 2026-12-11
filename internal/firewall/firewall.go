// Package firewall 做规则匹配顺序与默认策略。
package firewall

// Rule 是一条规则。
type Rule struct {
	Port  int
	Proto string
	Drop  bool
}

// Decide 返回是否丢弃：先命中先决。
func Decide(rs []Rule, port int, proto string, def bool) bool {
	for _, r := range rs {
		if r.Port == port && r.Proto == proto {
			return r.Drop
		}
	}
	return def
}

// Shadows 返回被前面规则完全覆盖的规则数。
func Shadows(rs []Rule) int {
	seen := map[string]bool{}
	n := 0
	for _, r := range rs {
		key := r.Proto + ":" + itoa(r.Port)
		if seen[key] {
			n++
		}
		seen[key] = true
	}
	return n
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
