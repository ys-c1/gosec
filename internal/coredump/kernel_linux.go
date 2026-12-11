//go:build linux

package coredump

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Linux prctl 选项（sys/prctl.h）。
const (
	prGetDumpable = 3
	prSetDumpable = 4
)

// dumpableFilterOff 关掉所有页的转储。
const dumpableFilterOff = "0\n"

func captureBaseline() (baseline, error) {
	var b baseline
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &b.core); err != nil {
		return b, err
	}
	d, err := getDumpable()
	if err != nil {
		return b, err
	}
	b.dump = d
	if raw, err := os.ReadFile("/proc/self/coredump_filter"); err == nil {
		b.filter = strings.TrimSpace(string(raw))
		b.hasFilter = true
	}
	return b, nil
}

func restoreBaseline(b baseline, restoreFilter bool) error {
	var first error
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &b.core); err != nil {
		first = fmt.Errorf("coredump: 恢复 RLIMIT_CORE 失败: %w", err)
	}
	if err := setDumpable(b.dump); err != nil && first == nil {
		first = fmt.Errorf("coredump: 恢复 dumpable 失败: %w", err)
	}
	// 只有确实由我们改写过过滤器时才需要恢复；没写过就保持内核原值。
	if restoreFilter && b.hasFilter {
		if err := writeFilterRaw(b.filter); err != nil && first == nil && !isReadOnly(err) {
			first = fmt.Errorf("coredump: 恢复 coredump_filter 失败: %w", err)
		}
	}
	return first
}

// applyDecision 按快照落地内核开关，并报告是否实际改写过 coredump_filter
// （只有改写过的才需要在 Disarm 时恢复）。
//
// 允许转储时恢复基线限额与 dumpable，并按需写入 coredump_filter；
// 不会把基线本身为 0 的转储偷偷打开。
//
// 拒绝转储时依次关闭限额、dumpable 与过滤器。coredump_filter 是
// 纵深防御：某些内核/沙箱把该文件设为只读，此时前两道防线仍然成立，
// 因此只读失败不算封堵失败；其余错误一律上报。
func applyDecision(st *guardState, b baseline) (filterWritten bool, err error) {
	if st.decision.Dump {
		if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &b.core); err != nil {
			return false, fmt.Errorf("coredump: 恢复 RLIMIT_CORE 失败: %w", err)
		}
		if err := setDumpable(b.dump); err != nil {
			return false, fmt.Errorf("coredump: 恢复 dumpable 失败: %w", err)
		}
		// 允许转储时把过滤器恢复成调用方指定的值；未指定则还原基线，
		// 避免从“拒绝”切回“允许”后仍残留全关的过滤器。
		var werr error
		switch {
		case st.cfg.CoreFilter != 0:
			werr = writeFilter(st.cfg.CoreFilter)
		case b.hasFilter:
			werr = writeFilterRaw(b.filter)
		default:
			return false, nil
		}
		if werr != nil && !isReadOnly(werr) {
			return false, fmt.Errorf("coredump: 写入 coredump_filter 失败: %w", werr)
		}
		return werr == nil, nil
	}

	var first error
	// 只压软限，保留硬限：硬限一旦被调低，非特权进程就再也恢复不回来，
	// Disarm 会失效。软限为 0 时内核同样不会写 core。
	noCore := b.core
	noCore.Cur = 0
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &noCore); err != nil {
		first = fmt.Errorf("coredump: 关闭 RLIMIT_CORE 失败: %w", err)
	}
	if err := setDumpable(0); err != nil && first == nil {
		first = fmt.Errorf("coredump: 关闭 dumpable 失败: %w", err)
	}
	if err := writeFilter(0); err == nil {
		filterWritten = true
	} else if !isReadOnly(err) && first == nil {
		first = fmt.Errorf("coredump: 关闭 coredump_filter 失败: %w", err)
	}
	return filterWritten, first
}

func isReadOnly(err error) bool {
	return os.IsPermission(err) || strings.Contains(err.Error(), "read-only")
}

func getDumpable() (int, error) {
	r, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prGetDumpable, 0, 0, 0, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(r), nil
}

func setDumpable(v int) error {
	_, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetDumpable, uintptr(v), 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// writeFilter 写 /proc/self/coredump_filter。掩码必须写成十六进制；
// 内核按 16 进制解析，写成十进制 0 与 "0" 等价，这里统一格式。
func writeFilter(mask uint64) error {
	return writeFilterRaw(strconv.FormatUint(mask, 16))
}

// writeFilterRaw 把已经格式化好的掩码写回内核，供基线恢复使用。
func writeFilterRaw(raw string) error {
	return os.WriteFile("/proc/self/coredump_filter", []byte(strings.TrimSpace(raw)+"\n"), 0o644)
}
