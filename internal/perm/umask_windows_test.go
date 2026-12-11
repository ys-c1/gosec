//go:build windows

package perm

// setUmask 在 Windows 上无对应语义，返回 0 由调用方跳过断言。
func setUmask(mask int) int { return 0 }
