//go:build linux

package integrity

import "syscall"

// mkfifo 建一个命名管道，用于验证非普通文件被跳过而不是被阻塞打开。
func mkfifo(path string, mode uint32) error { return syscall.Mkfifo(path, mode) }
