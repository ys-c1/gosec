//go:build linux

package coredump

import (
	"fmt"
	"os"
	"strings"
	"syscall"
)

// baseline 记录 Arm 之前的内核配置，用于 Disarm 精确恢复。
type baseline struct {
	core      syscall.Rlimit
	dump      int
	filter    string
	hasFilter bool
}

// KernelStatus 是当前进程转储相关内核开关的只读快照，
// 便于调用方在加载密钥前后做自检或落审计日志。
type KernelStatus struct {
	CoreLimit  uint64
	CoreMax    uint64
	Dumpable   int
	Filter     string
	FilterRead bool
}

// String 返回便于日志阅读的内核状态。
func (s KernelStatus) String() string {
	return fmt.Sprintf("core=%d/%d dumpable=%d filter=%s", s.CoreLimit, s.CoreMax, s.Dumpable, s.Filter)
}

// CoreDumpBlocked 报告内核层面是否确实无法写出含数据的 core：
// dumpable 为 0 或限额为 0 即视为已封堵。过滤器只作为附加证据。
func (s KernelStatus) CoreDumpBlocked() bool {
	return s.Dumpable == 0 || s.CoreLimit == 0
}

// KernelState 读取当前进程的转储内核开关。
func KernelState() (KernelStatus, error) {
	var s KernelStatus
	var r syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &r); err != nil {
		return s, err
	}
	s.CoreLimit, s.CoreMax = r.Cur, r.Max
	d, err := getDumpable()
	if err != nil {
		return s, err
	}
	s.Dumpable = d
	if raw, err := os.ReadFile("/proc/self/coredump_filter"); err == nil {
		s.Filter = strings.TrimSpace(string(raw))
		s.FilterRead = true
	}
	return s, nil
}

// FilterIsOff 报告 coredump_filter 是否已关掉全部页。
func (s KernelStatus) FilterIsOff() bool {
	if !s.FilterRead {
		return false
	}
	v := strings.TrimSpace(s.Filter)
	return v == "0" || strings.TrimLeft(v, "0") == ""
}
