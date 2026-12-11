//go:build linux

package authfail

import (
	"fmt"
	"os"
	"syscall"
)

type rusage struct {
	utime int64 // 微秒
	stime int64 // 微秒
}

func readRusage(r *rusage) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return
	}
	toUs := func(t syscall.Timeval) int64 { return int64(t.Sec)*1_000_000 + int64(t.Usec) }
	r.utime = toUs(ru.Utime)
	r.stime = toUs(ru.Stime)
}

// cpuTimeMs 返回本进程用户态+内核态 CPU 时间（毫秒），不依赖第三方库。
func cpuTimeMs() int64 {
	var ru rusage
	readRusage(&ru)
	return (ru.utime + ru.stime) / 1000
}

// residentBytes 读取 /proc/self/statm 得到常驻内存字节数。
func residentBytes() uint64 {
	f, err := os.Open("/proc/self/statm")
	if err != nil {
		return 0
	}
	defer f.Close()
	var size, resident uint64
	if _, err := fmt.Fscanf(f, "%d %d", &size, &resident); err != nil {
		return 0
	}
	return resident * uint64(os.Getpagesize())
}
