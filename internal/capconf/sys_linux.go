//go:build linux

package capconf

import (
	"syscall"
	"unsafe"
)

// 本文件集中放原始系统调用，便于审计与替换（例如在测试里按需注入失败）。

var (
	errCapUnsupported   = syscall.EINVAL
	errPrctlUnsupported = syscall.EINVAL
)

func rawCapget(h *capHeader, d *[2]capData) error {
	_, _, e := syscall.RawSyscall(syscall.SYS_CAPGET,
		uintptr(unsafe.Pointer(h)), uintptr(unsafe.Pointer(&d[0])), 0)
	if e != 0 {
		if e == syscall.ENOSYS || e == syscall.EINVAL {
			return errCapUnsupported
		}
		return e
	}
	return nil
}

// rawCapsetAll 在所有 OS 线程上执行 capset(2)。capability 是 per-thread
// 属性，只改当前线程会让 Go 运行时调度到的其它线程保留旧能力。
//
// cgo 链接的程序里 AllThreadsSyscall 固定返回 ENOTSUP。此时退回只在当前
// 线程执行 capset：这是有损降级（其它线程可能仍是旧位图），只应出现在
// 无法避免 cgo 的场景（例如 -race 测试二进制）；验收驱动与正式服务应
// 以 CGO_ENABLED=0 构建，脚本已如此设置。
func rawCapsetAll(h *capHeader, d *[2]capData) error {
	a1 := uintptr(unsafe.Pointer(h))
	a2 := uintptr(unsafe.Pointer(&d[0]))
	_, _, e := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, a1, a2, 0)
	if e == 0 {
		return nil
	}
	if e != syscall.ENOTSUP {
		return e
	}
	_, _, e = syscall.RawSyscall(syscall.SYS_CAPSET, a1, a2, 0)
	if e != 0 {
		return e
	}
	return nil
}

func rawPrctl(option, a2, a3 uintptr) (int, error) {
	r, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, option, a2, a3, 0, 0, 0)
	if e != 0 {
		if e == syscall.EINVAL || e == syscall.ENOSYS {
			return 0, errPrctlUnsupported
		}
		return 0, e
	}
	return int(r), nil
}

func rawCapbsetRead(n int) (bool, error) {
	v, err := rawPrctl(prCapbsetRead, uintptr(n), 0)
	if err != nil {
		return false, err
	}
	return v != 0, nil
}

func rawCapbsetDrop(n int) error {
	_, err := rawPrctl(prCapbsetDrop, uintptr(n), 0)
	return err
}

func rawAmbientIsSet(n int) (bool, error) {
	v, err := rawPrctl(prCapAmbient, ambientIsSet, uintptr(n))
	if err != nil {
		return false, err
	}
	return v != 0, nil
}

func rawAmbientClearAll() error {
	_, err := rawPrctl(prCapAmbient, ambientClearAll, 0)
	return err
}

func rawAmbientRaise(n int) error {
	_, err := rawPrctl(prCapAmbient, ambientRaise, uintptr(n))
	return err
}

func rawSetNoNewPrivs() error {
	_, err := rawPrctl(prSetNoNewPriv, 1, 0)
	return err
}

func rawGetNoNewPrivs() (int, error) {
	return rawPrctl(prGetNoNewPriv, 0, 0)
}
