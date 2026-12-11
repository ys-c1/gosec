// Package devaccess 做设备访问控制。
package devaccess

// Rule 是设备规则。
type Rule struct {
	Major  int
	Minor  int
	Allow  bool
}

// Decide 返回是否允许访问设备，未命中按默认值。
func Decide(rs []Rule, major, minor int, def bool) bool {
	for _, r := range rs {
		if r.Major == major && r.Minor == minor {
			return r.Allow
		}
	}
	return def
}
