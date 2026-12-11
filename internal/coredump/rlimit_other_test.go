//go:build !linux

package coredump

// 非 Linux 平台没有可修改的核心转储限额；返回错误让调用方按环境不支持跳过。
type rlimit struct {
	Cur uint64
	Max uint64
}

func getCoreRlimit(rl *rlimit) error { return ErrUnsupported }

func setCoreRlimit(rl rlimit) error { return ErrUnsupported }
