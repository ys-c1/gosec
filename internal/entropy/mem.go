package entropy

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// ResidentMemoryBytes 读取当前进程的 VmRSS（常驻物理内存，字节）。
// 非 Linux 或 /proc 不可用时返回 ok=false。
func ResidentMemoryBytes() (uint64, bool) {
	return readProcStatusField("VmRSS")
}

// PeakResidentMemoryBytes 读取当前进程的 VmHWM（历史峰值 RSS，字节）。
func PeakResidentMemoryBytes() (uint64, bool) {
	return readProcStatusField("VmHWM")
}

// readProcStatusField 解析 /proc/self/status 中形如 "VmRSS:\t 4920 kB" 的字段。
func readProcStatusField(field string) (uint64, bool) {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0, false
	}
	defer f.Close()

	prefix := field + ":"
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64), 1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, prefix))
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			return 0, false
		}
		value, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return 0, false
		}
		// /proc 状态字段默认单位 kB。
		if len(fields) > 1 && strings.EqualFold(fields[1], "kB") {
			value *= 1024
		}
		return value, true
	}
	return 0, false
}
