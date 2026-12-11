//go:build linux

package memlock

import (
	"encoding/binary"
	"errors"
	"math"
	"os"
	"syscall"
	"unsafe"
)

const (
	madvDontDump  = 0x10 // MADV_DONTDUMP，syscall 包在 linux/amd64 上未导出
	rlimitMemlock = 8    // RLIMIT_MEMLOCK，同上
	maxInt        = int(^uint(0) >> 1)
	// Mlock 限额的常见上限；内核把 RLIM_INFINITY 报成 2^64-1。
	rlimInfinity = ^uint64(0)
)

func pageSize() int { return os.Getpagesize() }

// maxRegionSize 限制单次分配，保证 roundPage 不溢出且额度计算安全。
func maxRegionSize() int { return math.MaxInt32 }

func roundPage(n int) int {
	ps := pageSize()
	return (n + ps - 1) / ps * ps
}

func mmapRegion(size int) ([]byte, error) {
	return syscall.Mmap(-1, 0, size, syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_PRIVATE|syscall.MAP_ANON)
}

func unmapRegion(b []byte) error { return syscall.Munmap(b) }

func lockRegion(b []byte) error {
	err := syscall.Mlock(b)
	if errors.Is(err, syscall.ENOMEM) || errors.Is(err, syscall.EPERM) {
		return ErrLimit
	}
	if errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EOPNOTSUPP) {
		return ErrUnsupported
	}
	return err
}

func unlockRegion(b []byte) error { return syscall.Munlock(b) }

// dontDump 尽力让内存不进入核心转储；失败不影响锁定语义。
func dontDump(b []byte) {
	_, _, _ = syscall.Syscall(syscall.SYS_MADVISE,
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), madvDontDump)
}

// memlockRlimit 返回 RLIMIT_MEMLOCK 软上限；RLIM_INFINITY 时返回 -1。
func memlockRlimit() (int, error) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(rlimitMemlock, &rl); err != nil {
		return 0, err
	}
	if rl.Cur == rlimInfinity || rl.Cur > uint64(maxInt) {
		return -1, nil
	}
	return int(rl.Cur), nil
}

// swapped 读取 /proc/self/pagemap 判断区域是否有页已被换出。
// 无权限（PFN 被清零）时返回错误，调用方应据此判定“无法确认”，而不是
// 默认安全。
func swapped(b []byte) (bool, error) {
	pages := len(b) / pageSize()
	if pages == 0 {
		return false, nil
	}
	f, err := os.Open("/proc/self/pagemap")
	if err != nil {
		return false, err
	}
	defer f.Close()

	buf := make([]byte, pages*8)
	off := int64(uintptr(unsafe.Pointer(&b[0]))/uintptr(pageSize())) * 8
	if _, err := f.ReadAt(buf, off); err != nil {
		return false, err
	}
	for i := 0; i < pages; i++ {
		e := binary.LittleEndian.Uint64(buf[i*8:])
		if e&(1<<62) != 0 {
			return true, nil
		}
	}
	return false, nil
}
