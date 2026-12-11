//go:build linux

package firewall

import (
	"os"
	"strconv"
	"strings"
)

// RSSBytes 读取当前进程的常驻内存 VmRSS 与历史峰值 VmHWM（字节）。
// “常驻内存 16MB 以内”按 VmRSS 验收。
func RSSBytes() (rss, hwm uint64, ok bool) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, 0, false
	}
	var rssKB, hwmKB uint64
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "VmRSS:":
			rssKB = v
		case "VmHWM:":
			hwmKB = v
		}
	}
	if rssKB == 0 {
		return 0, 0, false
	}
	return rssKB << 10, hwmKB << 10, true
}
