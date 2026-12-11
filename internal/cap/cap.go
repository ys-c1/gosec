// Package cap 管理能力集与提权判定。
package cap

// Set 是能力位图。
type Set map[string]bool

// Has 判断是否具备某能力。
func (s Set) Has(name string) bool { return s[name] }

// Drop 丢弃能力，返回丢弃个数。
func (s Set) Drop(names []string) int {
	n := 0
	for _, name := range names {
		if s[name] {
			delete(s, name)
			n++
		}
	}
	return n
}

// Subset 判断 a 是否被 b 完全包含。
func Subset(a, b Set) bool {
	for name := range a {
		if !b[name] {
			return false
		}
	}
	return true
}
