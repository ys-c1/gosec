package perm

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

// TestConcurrentCreateOnDisk 是并发落盘的验收：多 goroutine 同时创建，
// 每个创建者立刻 Lstat 自己写的 inode，所有观测必须等于策略值。
//
// 创建路径不请求 0666，open 的请求值就是策略值，内核只可能按进程 umask
// 收紧；因此任何观测都不可能越过策略。这里还用 -race 覆盖共享状态。
func TestConcurrentCreateOnDisk(t *testing.T) {
	for _, um := range []int{0, 0o022, 0o027, 0o077} {
		p := MustPolicy(um)
		dir := t.TempDir()
		const (
			workers = 24
			files   = 1200
		)
		var mu sync.Mutex
		seen := map[os.FileMode]int{}
		var bad int
		var wg sync.WaitGroup
		var errCount int
		ch := make(chan int)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				buf := make([]byte, 0, 256)
				for i := range ch {
					buf = buf[:0]
					buf = append(buf, dir...)
					buf = append(buf, "/f-"...)
					buf = appendInt(buf, i)
					f, err := p.CreateFile(string(buf))
					if err != nil {
						mu.Lock()
						errCount++
						mu.Unlock()
						continue
					}
					f.Close()
					st, err := os.Lstat(string(buf))
					if err != nil {
						mu.Lock()
						errCount++
						mu.Unlock()
						continue
					}
					m := st.Mode().Perm()
					mu.Lock()
					seen[m]++
					if m&^p.FileMode() != 0 {
						bad++
					}
					mu.Unlock()
				}
			}()
		}
		for i := 0; i < files; i++ {
			ch <- i
		}
		close(ch)
		wg.Wait()

		if errCount != 0 || bad != 0 {
			t.Fatalf("umask %#o：错误 %d，越界观测 %d", um, errCount, bad)
		}
		if len(seen) != 1 {
			t.Fatalf("umask %#o：观测到多种权限 %v", um, seen)
		}
		for m, n := range seen {
			if m != p.FileMode() || n != files {
				t.Fatalf("umask %#o：观测 %#o x%d 应为 %#o x%d", um, m, n, p.FileMode(), files)
			}
		}
	}
}

// TestUmaskZeroNoDegrade 守住边界：策略 umask 为 0 时，落盘必须是
// 0666（文件）与 0777（目录），不能被任何内部收紧逻辑悄悄改小。
func TestUmaskZeroNoDegrade(t *testing.T) {
	p := MustPolicy(0)
	dir := t.TempDir()
	sub := filepath.Join(dir, "d")
	if err := p.Mkdir(sub); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Lstat(sub); err != nil || st.Mode().Perm() != 0o777 {
		t.Fatalf("umask 0 目录应 0777：%v %v", st.Mode().Perm(), err)
	}
	f, err := p.CreateFile(filepath.Join(sub, "f"))
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	st, err := os.Lstat(filepath.Join(sub, "f"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o666 {
		t.Fatalf("umask 0 文件应 0666，实际 %#o", st.Mode().Perm())
	}
}

// TestCreateUnderStricterUmask 覆盖反向边界：进程 umask 比策略更严时，
// 内核先收紧、随后 chmod 拉回策略值，终态仍是策略值。
func TestCreateUnderStricterUmask(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 无 umask")
	}
	old := setUmask(0o077)
	defer setUmask(old)

	p := MustPolicy(0o022) // 策略比进程 umask 宽松
	path := filepath.Join(t.TempDir(), "f")
	f, err := p.CreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("应回到策略值 0644，实际 %#o", st.Mode().Perm())
	}
}

func appendInt(b []byte, n int) []byte {
	if n == 0 {
		return append(b, '0')
	}
	var tmp [20]byte
	i := len(tmp)
	for n > 0 {
		i--
		tmp[i] = byte('0' + n%10)
		n /= 10
	}
	return append(b, tmp[i:]...)
}
