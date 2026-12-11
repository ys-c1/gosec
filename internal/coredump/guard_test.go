package coredump

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// 静态判定：策略优先级
// ---------------------------------------------------------------------------

// 事故根因回归：只要进程持有密钥，即使转储开启、目录可写，
// 也必须拒绝；不能让调用点的一个 true 把策略翻回去。
func TestSensitiveAlwaysDenied(t *testing.T) {
	dir := t.TempDir()
	cases := []Config{
		{DumpEnabled: true, Sensitive: true, Dir: dir},
		{DumpEnabled: true, Sensitive: true, Dir: filepath.Join(dir, "missing")},
		{DumpEnabled: false, Sensitive: true, Dir: dir},
		{DumpEnabled: true, Sensitive: true},
	}
	for _, cfg := range cases {
		g := New(cfg)
		d := g.Decide()
		if d.Dump || d.Reason != ReasonSensitive {
			t.Fatalf("敏感进程必须拒绝转储: %+v -> %+v", cfg, d)
		}
	}
}

func TestDecisionTable(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		cfg  Config
		want Reason
		dump bool
	}{
		{"允许：开启且目录可写", Config{DumpEnabled: true, Dir: dir}, ReasonAllowed, true},
		{"拒绝：显式关闭", Config{DumpEnabled: false, Dir: dir}, ReasonDisabled, false},
		{"拒绝：目录不存在", Config{DumpEnabled: true, Dir: filepath.Join(dir, "nope")}, ReasonDirUnwritable, false},
		{"拒绝：敏感优先于一切", Config{DumpEnabled: true, Sensitive: true, Dir: dir}, ReasonSensitive, false},
		{"允许：空目录沿用系统 core_pattern", Config{DumpEnabled: true}, ReasonAllowed, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := New(c.cfg)
			got := g.Decide()
			if got.Dump != c.dump || got.Reason != c.want {
				t.Fatalf("判定错误：%+v（要 %v/%v）", got, c.dump, c.want)
			}
		})
	}
}

// 目录探测必须做真实写入，而不是只看 mode 位。
func TestDirProbeDoesNotTrustModeBits(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 不受目录权限限制，本测试只对非特权用户有意义")
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "ro")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(sub, 0o755) // 让 t.TempDir 清理成功

	g := New(Config{DumpEnabled: true, Dir: sub})
	if d := g.Decide(); d.Dump || d.Reason != ReasonDirUnwritable {
		t.Fatalf("只读目录应判不可写：%+v", d)
	}
	if g.DirWritable() {
		t.Fatal("探测结果应为不可写")
	}

	// 边界不退化：目录恢复可写后 Refresh 收敛回允许。
	if err := os.Chmod(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := g.Refresh(); err != nil {
		t.Fatal(err)
	}
	if d := g.Decide(); !d.Dump || d.Reason != ReasonAllowed {
		t.Fatalf("目录恢复可写后应允许：%+v", d)
	}
}

// ---------------------------------------------------------------------------
// 并发：策略一致性 + 计数不丢
// ---------------------------------------------------------------------------

// 并发更新与判定同时进行时，任何一次观测到的 (Revision, Reason) 都必须
// 来自同一份完整快照，不能出现“新修订号配旧原因”的撕裂。
func TestConcurrentPolicyConsistency(t *testing.T) {
	dir := t.TempDir()
	badDir := filepath.Join(dir, "missing")
	configs := []Config{
		{DumpEnabled: true, Dir: dir},                  // rev%3==0 allow
		{DumpEnabled: true, Sensitive: true, Dir: dir}, // rev%3==1 sensitive
		{DumpEnabled: true, Dir: badDir},               // rev%3==2 dir-unwritable
	}
	g := New(configs[0])

	// 记录每个修订号对应的应得结论。更新侧在持锁状态下同时记下
	// (修订号, 结论)，读者只按修订号查表，不依赖内部递增细节。
	var mu sync.Mutex
	expected := map[uint64]Reason{g.Revision(): ReasonAllowed}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				cfg := configs[i%len(configs)]
				mu.Lock()
				err := g.Update(cfg)
				if err == nil {
					expected[g.Revision()] = wantReason(cfg, badDir)
				}
				mu.Unlock()
				_ = err
			}
		}
	}()

	var observed atomic.Uint64
	errs := make(chan string, 16)
	for n := 0; n < runtime.GOMAXPROCS(0)*4; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < 20000; k++ {
				d := g.Decide()
				observed.Add(1)

				mu.Lock()
				want, ok := expected[d.Revision]
				mu.Unlock()
				if !ok {
					continue // 记录尚未追上，跳过这一次
				}
				if d.Reason != want {
					select {
					case errs <- fmt.Sprintf("rev=%d reason=%v want=%v", d.Revision, d.Reason, want):
					default:
					}
					return
				}
				if d.Dump != (d.Reason == ReasonAllowed) {
					select {
					case errs <- fmt.Sprintf("rev=%d dump=%v reason=%v 不自洽", d.Revision, d.Dump, d.Reason):
					default:
					}
					return
				}
			}
		}()
	}

	time.Sleep(50 * time.Millisecond)
	close(stop)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	if observed.Load() == 0 {
		t.Fatal("没有观测到判定")
	}
}

// wantReason 是测试侧对策略优先级的独立期望，来源与实现分开书写，
// 避免用实现给自己判卷。
func wantReason(cfg Config, badDir string) Reason {
	switch {
	case cfg.Sensitive:
		return ReasonSensitive
	case !cfg.DumpEnabled:
		return ReasonDisabled
	case cfg.Dir == badDir:
		return ReasonDirUnwritable
	default:
		return ReasonAllowed
	}
}

// 计数与判定结论必须对得上，说明热路径没有丢更新。
func TestStatsMatchDecisions(t *testing.T) {
	g := New(Config{DumpEnabled: true})
	const n = 10000
	for i := 0; i < n; i++ {
		_ = g.Decide()
	}
	st := g.Stats()
	if st.Decisions != n || st.Allowed != n || st.Denied != 0 {
		t.Fatalf("计数错误：%+v", st)
	}

	_ = g.Update(Config{DumpEnabled: true, Sensitive: true})
	for i := 0; i < 100; i++ {
		_ = g.Decide()
	}
	st = g.Stats()
	if st.Denied != 100 || st.Allowed != n {
		t.Fatalf("敏感判定的拒绝计数错误：%+v", st)
	}
}

// ---------------------------------------------------------------------------
// 性能与内存
// ---------------------------------------------------------------------------

var sinkDecision Decision

// 验收：单次判定 0.05ms（50µs）以内。取 10 万次平均，避免单次抖动误判。
func TestDecisionLatency(t *testing.T) {
	g := New(Config{DumpEnabled: true, Sensitive: true, Dir: t.TempDir()})
	const n = 100000
	start := time.Now()
	for i := 0; i < n; i++ {
		sinkDecision = g.Decide()
	}
	avg := time.Since(start) / n
	t.Logf("平均判定耗时 %s（上限 50µs）", avg)
	if avg >= 50*time.Microsecond {
		t.Fatalf("平均判定 %s 超过 0.05ms 上限", avg)
	}
}

// 验收：常驻内存 8MB 以内；判定路径零分配才能守住这个上限。
func TestResidentMemory(t *testing.T) {
	g := New(Config{DumpEnabled: true, Sensitive: true, Dir: t.TempDir()})
	if n := g.RetainedBytes(); n >= 8<<20 {
		t.Fatalf("常驻内存 %d 字节超过 8MB", n)
	}

	allocs := testing.AllocsPerRun(10000, func() {
		sinkDecision = g.Decide()
	})
	t.Logf("单次判定分配 %v 次，常驻估算 %d 字节", allocs, g.RetainedBytes())
	if allocs != 0 {
		t.Fatalf("判定路径发生 %v 次分配，应为 0", allocs)
	}

	// 反复更新策略不应累积状态：Guard 只持有当前快照。
	for i := 0; i < 10000; i++ {
		_ = g.Update(Config{DumpEnabled: i%2 == 0, Sensitive: true})
	}
	runtime.GC()
	if n := g.RetainedBytes(); n >= 8<<20 {
		t.Fatalf("更新后常驻内存 %d 字节超过 8MB", n)
	}
}

func BenchmarkDecideAllowed(b *testing.B) {
	g := New(Config{DumpEnabled: true, Dir: b.TempDir()})
	for i := 0; i < b.N; i++ {
		sinkDecision = g.Decide()
	}
}

func BenchmarkDecideSensitive(b *testing.B) {
	g := New(Config{DumpEnabled: true, Sensitive: true})
	for i := 0; i < b.N; i++ {
		sinkDecision = g.Decide()
	}
}

// ---------------------------------------------------------------------------
// 内核侧封堵（真实进程、真实崩溃）
// ---------------------------------------------------------------------------

const crashSecret = "COREDUMP-PLAINTEXT-SECRET-7f3a9c0e-4b2d-11ee"

// TestHelperCrashProcess 不是普通测试：它由 TestCrashLeavesNoPlaintext
// 作为子进程拉起，按 COREDUMP_HELPER 指定的模式准备内存后真实崩溃。
func TestHelperCrashProcess(t *testing.T) {
	mode := os.Getenv("COREDUMP_HELPER")
	if mode == "" {
		t.Skip("仅作为崩溃子进程运行")
	}

	// 父进程的软限额可能为 0，但硬限额通常允许抬升；这样“未防护”模式
	// 才能真的写出 core，证明测试环境里的复现链路是通的。
	raiseCoreLimitOrExit()

	secret := make([]byte, len(crashSecret))
	copy(secret, crashSecret)
	runtime.KeepAlive(secret)

	switch mode {
	case "guard":
		g := New(Config{DumpEnabled: true, Sensitive: true})
		if err := g.Arm(); err != nil {
			fmt.Println("arm:", err)
			os.Exit(3)
		}
	case "raw":
		// 事故现场：没有任何防护。
	default:
		fmt.Println("unknown mode:", mode)
		os.Exit(3)
	}

	runtime.KeepAlive(secret)
	var p *int
	*p = 1 // 真实 SIGSEGV，触发核心转储
}

type syscallRlimit = rlimit

// raiseCoreLimitOrExit 把 RLIMIT_CORE 软限抬到硬限；失败则以状态 3 退出，
// 由父进程识别为“环境不支持”并跳过。
func raiseCoreLimitOrExit() {
	var rl syscallRlimit
	if err := getCoreRlimit(&rl); err != nil {
		fmt.Println("getrlimit:", err)
		os.Exit(3)
	}
	rl.Cur = rl.Max
	if err := setCoreRlimit(rl); err != nil {
		fmt.Println("setrlimit:", err)
		os.Exit(3)
	}
}

// TestCrashLeavesNoPlaintext 复现事故：堆里持有密钥的进程崩溃后，
// 受 Guard 保护的进程不得在磁盘上留下任何 core；作为对照，
// 未防护的进程确实会写出含明文密钥的 core（证明复现链路有效）。
func TestCrashLeavesNoPlaintext(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("内核转储控制只在 Linux 上可用")
	}
	if !coreDumpsLandInCwd(t) {
		t.Skip("系统 core_pattern 不是本地文件，无法在测试目录验证转储")
	}

	rawDir := t.TempDir()
	rawCores, rawSecret := runCrashHelper(t, rawDir, "raw")
	t.Logf("未防护崩溃：core 文件 %d 个，含明文密钥=%v", rawCores, rawSecret)
	if rawCores == 0 {
		t.Skip("当前环境无法写出 core（可能被宿主策略禁止），跳过复现对照")
	}
	if !rawSecret {
		t.Fatalf("未防护进程应留下含明文密钥的 core，实际未找到（cores=%d）", rawCores)
	}

	guardDir := t.TempDir()
	cores, secret := runCrashHelper(t, guardDir, "guard")
	t.Logf("敏感进程崩溃：core 文件 %d 个，含明文密钥=%v", cores, secret)
	if cores != 0 {
		t.Fatalf("敏感进程崩溃后留下 %d 个 core 文件，必须为 0", cores)
	}
	if secret {
		t.Fatal("敏感进程的转储中发现了明文密钥")
	}
}

// TestConcurrentCrashesLeaveNoPlaintext 把“并发崩溃”落到真实进程上：
// 多个持密钥进程同时崩溃，转储目录里必须一个 core 都没有，
// 且每个子进程观测到的策略都是拒绝（与单进程结论一致）。
func TestConcurrentCrashesLeaveNoPlaintext(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("内核转储控制只在 Linux 上可用")
	}
	if !coreDumpsLandInCwd(t) {
		t.Skip("系统 core_pattern 不是本地文件，无法在测试目录验证转储")
	}

	const n = 8
	var wg sync.WaitGroup
	results := make(chan struct {
		cores  int
		secret bool
		err    error
	}, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cores, secret, err := crashOnce(t.TempDir(), "guard")
			results <- struct {
				cores  int
				secret bool
				err    error
			}{cores, secret, err}
		}()
	}
	wg.Wait()
	close(results)

	total := 0
	for r := range results {
		if r.err != nil {
			t.Fatal(r.err)
		}
		total += r.cores
		if r.secret {
			t.Fatal("并发崩溃的子进程留下了明文密钥转储")
		}
	}
	t.Logf("%d 个敏感进程并发崩溃，累计 core 文件 %d 个", n, total)
	if total != 0 {
		t.Fatalf("并发崩溃累计留下 %d 个 core，必须为 0", total)
	}
}

// runCrashHelper 在 dir 中拉起一个会崩溃的子进程，返回 core 文件数
// 以及是否有 core 含明文密钥。子进程无法 Arm 时按环境不支持跳过。
func runCrashHelper(t *testing.T, dir, mode string) (int, bool) {
	t.Helper()
	cores, secret, err := crashOnce(dir, mode)
	if err != nil {
		t.Fatal(err)
	}
	return cores, secret
}

// crashOnce 是可从任意 goroutine 调用的无 t 版本：出错时返回 error 而不是
// 触发 t.FailNow（后者不能在非测试 goroutine 里用）。
func crashOnce(dir, mode string) (int, bool, error) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperCrashProcess$", "-test.timeout=60s")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"COREDUMP_HELPER="+mode,
		"GOTRACEBACK=crash",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && strings.Contains(string(out), "arm:") {
			return 0, false, fmt.Errorf("子进程无法启用内核封堵（环境限制）：%s", strings.TrimSpace(string(out)))
		}
	}
	if !crashed(out, err) {
		return 0, false, fmt.Errorf("子进程未按预期崩溃：err=%v\n%s", err, out)
	}

	entries, rerr := os.ReadDir(dir)
	if rerr != nil {
		return 0, false, rerr
	}
	var cores []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "core") {
			continue
		}
		cores = append(cores, e.Name())
	}
	sort.Strings(cores)

	found := false
	for _, name := range cores {
		hit, err := fileContainsMarker(filepath.Join(dir, name), []byte(crashSecret), 0)
		if err != nil {
			return len(cores), found, err
		}
		if hit {
			found = true
		}
	}
	return len(cores), found, nil
}

// crashed 判断子进程是否以崩溃/abort 结束（GOTRACEBACK=crash 走 SIGABRT）。
func crashed(out []byte, err error) bool {
	if err == nil {
		return false
	}
	// 只认“确实崩了”的信号：退出码 3 表示环境不支持 Arm，
	// 其它非零退出（例如测试框架自身失败）不能算作复现成功。
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			switch ws.Signal() {
			case syscall.SIGSEGV, syscall.SIGABRT, syscall.SIGBUS, syscall.SIGILL:
				return true
			}
		}
	}
	text := string(out)
	return strings.Contains(text, "SIGSEGV") || strings.Contains(text, "SIGABRT")
}

// coreDumpsLandInCwd 判断系统是否会把 core 以普通文件写到进程 cwd。
// core_pattern 为管道（|...）或含无法展开的占位符时无法这样验证。
func coreDumpsLandInCwd(t *testing.T) bool {
	t.Helper()
	raw, err := os.ReadFile("/proc/sys/kernel/core_pattern")
	if err != nil {
		return false
	}
	pat := strings.TrimSpace(string(raw))
	if pat == "" || strings.HasPrefix(pat, "|") {
		return false
	}
	// 只有相对文件名（如 "core"）才会落在 cwd；绝对路径或含 % 占位符
	// 由内核决定位置，测试里不做猜测。
	return !strings.Contains(pat, "/") && !strings.Contains(pat, "%")
}

// ---------------------------------------------------------------------------
// 内核开关的读取/恢复
// ---------------------------------------------------------------------------

// Arm 之后进程必须在任何崩溃路径之前就已封堵：dumpable=0、限额=0、
// 过滤器=0；Disarm 则精确恢复 Arm 前的状态。
func TestArmAndDisarmKernelState(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("仅 Linux")
	}
	before, err := KernelState()
	if err != nil {
		t.Skipf("读取内核状态失败: %v", err)
	}

	g := New(Config{DumpEnabled: true, Sensitive: true})
	if err := g.Arm(); err != nil {
		t.Skipf("当前环境不允许修改转储开关: %v", err)
	}
	if !g.Armed() {
		t.Fatal("Arm 后应处于已接管状态")
	}

	armed, err := KernelState()
	if err != nil {
		t.Fatal(err)
	}
	if armed.Dumpable != 0 {
		t.Fatalf("dumpable 应为 0，实际 %d", armed.Dumpable)
	}
	if armed.CoreLimit != 0 {
		t.Fatalf("RLIMIT_CORE 软限应为 0，实际 %d", armed.CoreLimit)
	}
	if !armed.CoreDumpBlocked() {
		t.Fatal("内核层面应判为已封堵")
	}
	if armed.FilterRead && !armed.FilterIsOff() {
		// coredump_filter 只是第三道防线。部分内核/沙箱把它设为只读，
		// 此时前两道（dumpable、限额）仍必须生效；只在可写环境中断言。
		if err := os.WriteFile("/proc/self/coredump_filter", []byte("0\n"), 0o644); err != nil {
			t.Logf("coredump_filter 在当前环境不可写（%v），跳过过滤器断言", err)
		} else {
			t.Fatalf("coredump_filter 应为 0，实际 %q", armed.Filter)
		}
	}

	if err := g.Disarm(); err != nil {
		t.Fatalf("Disarm 失败: %v", err)
	}
	after, err := KernelState()
	if err != nil {
		t.Fatal(err)
	}
	if after.CoreLimit != before.CoreLimit || after.CoreMax != before.CoreMax || after.Dumpable != before.Dumpable {
		t.Fatalf("Disarm 未精确恢复：before=%+v after=%+v", before, after)
	}

	// 允许转储的策略不得把原本关闭的转储偷偷打开。
	g2 := New(Config{DumpEnabled: true, Dir: t.TempDir()})
	if err := g2.Arm(); err != nil {
		t.Fatalf("允许策略 Arm 失败: %v", err)
	}
	defer g2.Disarm()
	allowed, err := KernelState()
	if err != nil {
		t.Fatal(err)
	}
	if before.CoreLimit == 0 && allowed.CoreLimit != 0 {
		t.Fatal("基线限额为 0 时不应被打开")
	}
}

// 转储目录不可写这一边界：策略必须保持拒绝，且 Arm 后的内核状态
// 不因目录变化而“退化”回允许。
func TestUnwritableDirDoesNotDegrade(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 不受目录权限限制")
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "ro")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(sub, 0o755)

	g := New(Config{DumpEnabled: true, Dir: sub})
	if d := g.Decide(); d.Dump {
		t.Fatalf("不可写目录不得放行：%+v", d)
	}
	// 敏感标记与不可写目录同时出现时，原因仍以敏感优先；但 DirWritable
	// 必须如实反映探测结果，不能因为策略拒绝就谎报目录状态。
	_ = g.Update(Config{DumpEnabled: true, Sensitive: true, Dir: sub})
	if d := g.Decide(); d.Reason != ReasonSensitive {
		t.Fatalf("敏感应优先于目录原因：%+v", d)
	}
	if g.DirWritable() {
		t.Fatal("不可写目录不应被报告为可写")
	}
}
