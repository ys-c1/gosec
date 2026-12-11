//go:build !linux

package coredump

import "fmt"

// baseline 在非 Linux 平台没有可用的内核转储开关。
type baseline struct{}

// KernelStatus 在非 Linux 平台只保留可读的占位字段，
// 语义与 Linux 版本保持一致，方便调用方共用日志格式。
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

// CoreDumpBlocked 在非 Linux 平台无法保证，一律判为未封堵。
func (s KernelStatus) CoreDumpBlocked() bool { return false }

// FilterIsOff 在非 Linux 平台没有 coredump_filter。
func (s KernelStatus) FilterIsOff() bool { return false }

// KernelState 在非 Linux 平台返回空状态，由调用方按 CoreDumpBlocked 判失败关闭。
func KernelState() (KernelStatus, error) { return KernelStatus{}, ErrUnsupported }

func captureBaseline() (baseline, error) { return baseline{}, ErrUnsupported }

func restoreBaseline(baseline, bool) error { return ErrUnsupported }

func applyDecision(*guardState, baseline) (bool, error) { return false, ErrUnsupported }
