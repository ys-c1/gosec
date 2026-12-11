// Package memlock 做敏感内存锁定与换出检查。
package memlock

// Region 是一段内存。
type Region struct {
	Bytes  int
	Locked bool
	Swapped bool
}

// Unsafe 判断是否存在泄漏风险：敏感且已换出。
func Unsafe(r Region) bool { return r.Swapped && !r.Locked }

// Lockable 判断锁定额度是否够。
func Lockable(used, limit, need int) bool {
	if limit <= 0 || need <= 0 {
		return false
	}
	return used+need <= limit
}
