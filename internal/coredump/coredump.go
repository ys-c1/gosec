// Package coredump 做核心转储与信息泄露判定。
package coredump

// Policy 是转储策略。
type Policy struct {
	Enabled   bool
	ContainsSecret bool
	Path      string
}

// Leaks 判断是否会泄露敏感数据。
func Leaks(p Policy) bool {
	if !p.Enabled {
		return false
	}
	return p.ContainsSecret
}

// Safe 判断是否需要关闭。
func Safe(p Policy) bool { return !Leaks(p) }
