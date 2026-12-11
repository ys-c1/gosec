//go:build !windows

package perm

import "syscall"

// setUmask 设置进程 umask 并返回旧值。仅在测试里使用：
// 生产代码不得依赖进程 umask，它是进程级全局状态，会被其它库改掉。
func setUmask(mask int) int { return syscall.Umask(mask) }
