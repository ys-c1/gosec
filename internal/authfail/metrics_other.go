//go:build !linux

package authfail

// 非 Linux 平台不采集资源指标，资源验收用例在 Linux 上运行。

type rusage struct {
	utime int64
	stime int64
}

func readRusage(r *rusage) {}

func cpuTimeMs() int64 { return 0 }

func residentBytes() uint64 { return 0 }
