// 进程常驻内存采集：VmRSS 来自 /proc/self/status（当前实际驻留页），
// MaxRSS 来自 getrusage(2)（生命周期峰值，Linux 单位 KiB）。
package aslr

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// CurrentRSSKB 返回当前 VmRSS（KiB）；读取失败返回 0。
func CurrentRSSKB() int64 {
	return procStatusFieldKB("VmRSS")
}

// HighWaterRSSKB 返回 /proc/self/status 的 VmHWM（进程生命周期峰值常驻集，KiB）。
// 这是 Linux 内核维护的高水位，比 getrusage(2) 的 ru_maxrss 在 WSL2/短生命周期
// Go 进程场景下的记账更稳定可信；读取失败返回 0。
func HighWaterRSSKB() int64 {
	return procStatusFieldKB("VmHWM")
}

func procStatusFieldKB(name string) int64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	prefix := name + ":"
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, prefix) {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					return v
				}
			}
		}
	}
	return 0
}

// MaxRSSKB 返回 RUSAGE_SELF 的最大常驻集（KiB）；不支持时返回 0。
func MaxRSSKB() int64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return ru.Maxrss
}

// RSSLimitKB 是验收的常驻内存上限：8 MiB。
const RSSLimitKB int64 = 8 * 1024

// LatencyLimitMS 是验收的单次启动端到端耗时上限：20 ms。
const LatencyLimitMS = 20.0

// ConcurrentLatencyLimitMS 是并发波在共享机器上的争用耗时 sanity 上限。
// 并发验收口径是“布局互异 + 读回一致”，不是逐进程 20ms；48~64 路同时
// 启动在 16 核共享主机上观测到的 max 约 50ms，100ms 留足调度余量。
const ConcurrentLatencyLimitMS = 100.0
