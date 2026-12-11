//go:build linux

package coredump

import "syscall"

// rlimit 是测试与内核开关共用的资源上限表示。
type rlimit = syscall.Rlimit

func getCoreRlimit(rl *rlimit) error { return syscall.Getrlimit(syscall.RLIMIT_CORE, rl) }

func setCoreRlimit(rl rlimit) error { return syscall.Setrlimit(syscall.RLIMIT_CORE, &rl) }
