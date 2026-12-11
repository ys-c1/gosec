//go:build !linux

package memlock

import "os"

func pageSize() int { return os.Getpagesize() }

func maxRegionSize() int { return 1 << 30 }

func roundPage(n int) int {
	ps := pageSize()
	return (n + ps - 1) / ps * ps
}

// 非 Linux 平台不做真实锁定，明确报错而不是假装成功。
func mmapRegion(int) ([]byte, error) { return nil, ErrUnsupported }
func unmapRegion([]byte) error       { return nil }
func lockRegion([]byte) error        { return ErrUnsupported }
func unlockRegion([]byte) error      { return nil }
func dontDump([]byte)                {}
func memlockRlimit() (int, error)    { return 0, ErrUnsupported }
func swapped([]byte) (bool, error)   { return false, ErrUnsupported }
