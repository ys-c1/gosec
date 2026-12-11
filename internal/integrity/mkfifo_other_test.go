//go:build !linux

package integrity

import "errors"

func mkfifo(path string, mode uint32) error { return errors.New("当前平台不支持 FIFO") }
