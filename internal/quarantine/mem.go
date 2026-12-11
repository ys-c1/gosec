package quarantine

import (
	"os"
	"strconv"
	"strings"
)

// MemoryBudgetBytes 是验收要求的常驻内存上限：16 MiB。
const MemoryBudgetBytes uint64 = 16 << 20

// readProcStatusField 读取 /proc/self/status 中指定字段的字节数。
// 形如 "VmRSS:    12345 kB"。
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
			continue
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		return kb * 1024, true
	}
	return 0, false
}

// ResidentMemoryBytes 返回当前进程常驻内存 VmRSS（字节，Linux）。
// VmRSS 是进程当前实际驻留物理内存的页，对应验收所说的“常驻内存”。
// 非 Linux 平台或读取失败时 ok=false。
func ResidentMemoryBytes() (bytes uint64, ok bool) {
	return readProcStatusField("VmRSS")
}

// PeakResidentMemoryBytes 返回历史峰值常驻内存 VmHWM（字节，Linux）。
func PeakResidentMemoryBytes() (bytes uint64, ok bool) {
	return readProcStatusField("VmHWM")
}
