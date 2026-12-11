package coredump

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// ErrEmptyMarker 表示用于比对的密钥标记为空，空标记会匹配任意文件。
var ErrEmptyMarker = errors.New("coredump: 密钥标记不能为空")

// ScanLeaks 扫描 dir 顶层、内容包含 marker 的普通文件，返回其路径。
//
// 用途是事故善后：崩溃可能已经在磁盘上留下大量 core，先找出它们再处理。
// 只检查目录顶层的普通文件，不跟随符号链接、不进入子目录，避免越界；
// 内容按块流式比对，单文件内存占用与文件大小无关。
// maxBytes > 0 时只扫描前 maxBytes 字节，0 表示不设上限。
func ScanLeaks(dir string, marker []byte, maxBytes int64) ([]string, error) {
	if len(marker) == 0 {
		return nil, ErrEmptyMarker
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		// Type().IsRegular 对符号链接为 false，正好跳过。
		if !e.Type().IsRegular() {
			continue
		}
		path := filepath.Join(dir, e.Name())
		hit, err := fileContainsMarker(path, marker, maxBytes)
		if err != nil {
			return out, err
		}
		if hit {
			out = append(out, path)
		}
	}
	return out, nil
}

// Purge 删除调用方显式给出的文件，返回删除个数。
//
// 只接受普通文件：目录、符号链接一律跳过，防止一次误传把整个目录树删掉。
// 这是有意做成“先扫描、再显式删除”的两步 API，不做隐式清理。
func Purge(paths []string) (int, error) {
	var errs []error
	n := 0
	for _, path := range paths {
		fi, err := os.Lstat(path)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !fi.Mode().IsRegular() {
			errs = append(errs, &os.PathError{Op: "purge", Path: path, Err: errors.New("不是普通文件")})
			continue
		}
		if err := os.Remove(path); err != nil {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}

// fileContainsMarker 流式判断文件是否包含 marker。
// 读块时保留 len(marker)-1 字节重叠，保证跨块边界的匹配也能被发现。
func fileContainsMarker(path string, marker []byte, maxBytes int64) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()

	var src io.Reader = f
	if maxBytes > 0 {
		src = io.LimitReader(f, maxBytes)
	}

	const chunk = 64 << 10
	r := bufio.NewReaderSize(src, chunk)
	overlap := len(marker) - 1
	buf := make([]byte, chunk)
	window := make([]byte, 0, chunk+overlap)

	for {
		n, err := r.Read(buf)
		if n > 0 {
			window = append(window, buf[:n]...)
			if bytes.Contains(window, marker) {
				return true, nil
			}
			if len(window) > overlap {
				window = append(window[:0], window[len(window)-overlap:]...)
			}
		}
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
}
