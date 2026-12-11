// Package quarantine 做隔离与恢复判定。
package quarantine

// Item 是一个待处理对象。
type Item struct {
	ID     int
	Silent bool
	Reason string
}

// ShouldHold 判断是否应保持隔离：标记为静默异常且未给出原因。
func ShouldHold(it Item) bool {
	if it.Silent && it.Reason == "" {
		return true
	}
	return false
}

// Releasable 判断能否恢复。
func Releasable(it Item, approved bool) bool {
	if ShouldHold(it) {
		return false
	}
	return approved
}
