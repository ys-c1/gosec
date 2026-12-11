// Package ptrace 做调试附加限制判定。
package ptrace

// Scope 是附加范围。
type Scope struct {
	Allowed bool
	SameUID bool
	Priv    bool
}

// Permit 判断是否允许附加。
func Permit(s Scope) bool {
	if !s.Allowed {
		return false
	}
	return s.Priv || s.SameUID
}

// Denied 判断是否应拒绝。
func Denied(s Scope) bool { return !Permit(s) }
