package audit

import (
	"io"
	"io/fs"
	"sync"
	"syscall"
)

// faultFile 包裹真实文件，按调用次数注入写/同步故障，用于复现 ENOSPC、
// 半截写与 Sync 失败。所有读路径保持透传，确保恢复逻辑读到的是真实字节。
type faultFile struct {
	inner walWriter
	mu    sync.Mutex

	writeCalls   int
	failOnWrites map[int]bool // 哪些 WriteAt 调用序号（1-based）要失败
	partial      int          // 触发时先写入多少字节制造半截写
	writeErr     error

	syncCalls  int
	failSyncAt int // 1-based：第几次 Sync 触发故障，0 表示关闭
	syncErr    error
}

func (f *faultFile) ReadAt(p []byte, off int64) (int, error) {
	return f.inner.ReadAt(p, off)
}

func (f *faultFile) WriteAt(p []byte, off int64) (int, error) {
	f.mu.Lock()
	f.writeCalls++
	call := f.writeCalls
	trigger := f.failOnWrites[call]
	partial := f.partial
	writeErr := f.writeErr
	f.mu.Unlock()
	if !trigger {
		return f.inner.WriteAt(p, off)
	}
	n := 0
	if partial > 0 && partial < len(p) {
		n, _ = f.inner.WriteAt(p[:partial], off)
	}
	if writeErr != nil {
		return n, writeErr
	}
	return n, io.ErrShortWrite
}

func (f *faultFile) Truncate(size int64) error { return f.inner.Truncate(size) }

func (f *faultFile) Seek(offset int64, whence int) (int64, error) {
	return f.inner.Seek(offset, whence)
}

func (f *faultFile) Sync() error {
	f.mu.Lock()
	f.syncCalls++
	trigger := f.failSyncAt == f.syncCalls
	f.mu.Unlock()
	if trigger && f.syncErr != nil {
		return f.syncErr
	}
	return f.inner.Sync()
}

func (f *faultFile) Stat() (fs.FileInfo, error) { return f.inner.Stat() }

func (f *faultFile) Close() error { return f.inner.Close() }

// noSpacePathError 构造与内核返回形态一致的 ENOSPC 路径错误。
func noSpacePathError() error {
	return &fs.PathError{Op: "write", Path: walName, Err: syscall.ENOSPC}
}
