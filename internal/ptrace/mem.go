package ptrace

import (
	"os"
	"strconv"
	"strings"
)

// MemoryBudgetBytes 是验收要求的常驻内存上限：8 MiB。
const MemoryBudgetBytes uint64 = 8 << 20

// readProcStatusField 读取 /proc/self/status 中指定字段的数值（字节）。
// 形如 "VmRSS:    12345 kB" 的字段按 kB 解析。
func readProcStatusField(field string) (uint64, bool) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, false
	}
	prefix := field + ":"
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, false
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, false
		}
		return kb * 1024, true
	}
	return 0, false
}

// ResidentMemoryBytes 返回当前进程常驻内存 VmRSS（字节，Linux）。
// VmRSS 是进程当前实际驻留物理内存的页，对应验收所说的“常驻内存”。
// 非 Linux 或读取失败时 ok=false，调用方可回退到 runtime.MemStats。
func ResidentMemoryBytes() (bytes uint64, ok bool) {
	return readProcStatusField("VmRSS")
}

// PeakResidentMemoryBytes 返回历史峰值常驻内存 VmHWM（字节，Linux）。
func PeakResidentMemoryBytes() (bytes uint64, ok bool) {
	return readProcStatusField("VmHWM")
}
