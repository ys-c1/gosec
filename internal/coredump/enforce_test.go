package coredump

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

// Enforce 是敏感进程加载密钥前的最后一道闸：
// 未 Arm 时必须返回 ErrNotArmed，不能只给一个可被忽略的 bool。
func TestEnforceRequiresArm(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("仅 Linux")
	}
	g := New(Config{DumpEnabled: true, Sensitive: true})
	if err := g.Enforce(); !errors.Is(err, ErrNotArmed) {
		t.Fatalf("未 Arm 时应返回 ErrNotArmed，实际 %v", err)
	}

	before, err := KernelState()
	if err != nil {
		t.Skipf("读取内核状态失败: %v", err)
	}
	if err := g.Arm(); err != nil {
		t.Skipf("当前环境不允许修改转储开关: %v", err)
	}
	defer func() {
		if err := g.Disarm(); err != nil {
			t.Logf("Disarm: %v", err)
		}
	}()
	if err := g.Enforce(); err != nil {
		t.Fatalf("Arm 之后 Enforce 应通过，实际 %v", err)
	}

	// 允许转储的策略不需要内核封堵，Enforce 直接通过。
	g2 := New(Config{DumpEnabled: true, Dir: t.TempDir()})
	if err := g2.Enforce(); err != nil {
		t.Fatalf("允许转储时 Enforce 不应报错：%v", err)
	}

	// Arm 期间敏感策略会关掉 dumpable，Disarm 后应精确恢复。
	// 先恢复现场再读，避免把 Arm 期间的中间态当成“测试破坏”。
	if err := g.Disarm(); err != nil {
		t.Fatalf("Disarm 失败: %v", err)
	}
	after, err := KernelState()
	if err != nil {
		t.Fatal(err)
	}
	if after.CoreLimit != before.CoreLimit || after.Dumpable != before.Dumpable {
		t.Fatalf("测试打破内核状态：before=%+v after=%+v", before, after)
	}
}

// 并发崩溃观测：多个 goroutine 同时判定，结论必须与策略一致且计数不丢。
func TestConcurrentCrashObservations(t *testing.T) {
	g := New(Config{DumpEnabled: true, Sensitive: true})
	const goroutines = 32
	const rounds = 5000

	var inconsistencies atomic.Uint64
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < rounds; k++ {
				if g.Decide().Dump {
					inconsistencies.Add(1)
				}
			}
		}()
	}
	wg.Wait()

	if n := inconsistencies.Load(); n != 0 {
		t.Fatalf("并发观测到 %d 次允许转储，必须为 0", n)
	}
	st := g.Stats()
	if st.Decisions != goroutines*rounds {
		t.Fatalf("判定计数丢失：%d/%d", st.Decisions, goroutines*rounds)
	}
	if st.Allowed != 0 || st.Denied != goroutines*rounds {
		t.Fatalf("拒绝计数错误：%+v", st)
	}
}

// Wipe 之后原始密钥不得再出现在缓冲区里。
func TestWipe(t *testing.T) {
	buf := []byte("secret-material-1234")
	Wipe(buf)
	for _, b := range buf {
		if b != 0 {
			t.Fatalf("Wipe 后仍残留非零字节: %v", buf)
		}
	}
}
