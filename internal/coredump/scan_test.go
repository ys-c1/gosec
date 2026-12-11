package coredump

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 事故善后：目录里现有的 300 份明文 core 必须能被逐一找出来，
// 并且只命中真正含密钥的文件。
func TestScanLeaksFindsPlaintextDumps(t *testing.T) {
	dir := t.TempDir()
	const marker = "PLAINTEXT-KEY-MATERIAL"

	// 300 份含密钥的转储，文件名模仿 core.<pid>。
	var want []string
	for i := 0; i < 300; i++ {
		name := filepath.Join(dir, "core."+itoa(1000+i))
		body := strings.Repeat("x", 4096) + marker + strings.Repeat("y", 4096)
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		want = append(want, name)
	}
	// 不含密钥的普通文件不应被命中。
	clean := filepath.Join(dir, "app.log")
	if err := os.WriteFile(clean, []byte("nothing sensitive here"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := ScanLeaks(dir, []byte(marker), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("应命中 %d 个文件，实际 %d", len(want), len(got))
	}
	for _, path := range got {
		if path == clean {
			t.Fatal("不含密钥的文件被误判")
		}
	}

	n, err := Purge(got)
	if err != nil {
		t.Fatalf("清理失败: %v", err)
	}
	if n != len(want) {
		t.Fatalf("应删除 %d 个，实际 %d", len(want), n)
	}
	left, err := ScanLeaks(dir, []byte(marker), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("清理后仍残留 %d 个含密钥文件", len(left))
	}
	if _, err := os.Stat(clean); err != nil {
		t.Fatalf("不该删除无关文件: %v", err)
	}
}

// 标记跨读块边界时也必须命中——否则大 core 里靠后的密钥会漏检。
func TestScanLeaksCrossesChunkBoundary(t *testing.T) {
	dir := t.TempDir()
	marker := []byte("BOUNDARY-SECRET")
	// 让 marker 恰好跨过 64KiB 读取块边界。
	prefix := bytesRepeat('a', 64<<10-len(marker)/2)
	path := filepath.Join(dir, "core.big")
	if err := os.WriteFile(path, append(prefix, marker...), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ScanLeaks(dir, marker, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != path {
		t.Fatalf("跨块标记应命中：%v", got)
	}
}

// 空标记会匹配任意文件，必须直接报错而不是退化成“全部命中”。
func TestScanLeaksRejectsEmptyMarker(t *testing.T) {
	if _, err := ScanLeaks(t.TempDir(), nil, 0); err != ErrEmptyMarker {
		t.Fatalf("空标记应返回 ErrEmptyMarker，实际 %v", err)
	}
}

// Purge 的边界：目录与符号链接都不能被删除。
func TestPurgeRefusesNonRegular(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "real")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("文件系统不支持符号链接: %v", err)
	}

	n, err := Purge([]string{sub, link})
	if n != 0 {
		t.Fatalf("不应删除 %d 个非普通文件", n)
	}
	if err == nil {
		t.Fatal("应返回错误")
	}
	if _, err := os.Stat(sub); err != nil {
		t.Fatal("目录被误删")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatal("符号链接目标被误删")
	}
}

// maxBytes 限制只应影响扫描范围，不应误伤边界内的命中。
func TestScanLeaksRespectsLimit(t *testing.T) {
	dir := t.TempDir()
	marker := []byte("DEEP-SECRET")
	body := append(bytesRepeat('a', 1024), marker...)
	path := filepath.Join(dir, "core.x")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ScanLeaks(dir, marker, 512)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("512 字节内不应命中：%v", got)
	}
	got, err = ScanLeaks(dir, marker, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("2048 字节内应命中：%v", got)
	}
}

// 小工具：测试内构造重复字节、整数转字符串，避免额外依赖。
func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
