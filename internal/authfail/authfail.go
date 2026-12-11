// Package authfail 做认证失败计数与锁定。
package authfail

// State 是一次认证状态。
type State struct {
	Fails    int
	LockedAt int
}

// Lock 判断是否应锁定：失败次数达阈值。
func Lock(s State, threshold int) bool {
	if threshold <= 0 {
		return false
	}
	return s.Fails >= threshold
}

// Unlockable 判断锁定期是否已过。
func Unlockable(s State, now, lockMs int) bool {
	if s.Fails < 0 {
		return false
	}
	return now-s.LockedAt >= lockMs
}
