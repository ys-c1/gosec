package ptrace

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"
)

// memoryCheckName 与 RunAcceptance 中内存验收项的名称保持一致。
const memoryCheckName = "验收④ 常驻内存不超过 8MiB"

// tLogWriter 把验收回放的逐行输出转到 t.Log：
// `go test -v` 时直接可见，普通运行时由 testing 框架捕获。
type tLogWriter struct{ t *testing.T }

func (w tLogWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// TestTicketAcceptance 是工单六条验收标准的端到端功能回放，
// 与 `go run ./cmd/ptraceguard` 走同一个 RunAcceptance 引擎。
//
// 内存口径不在本测试进程内硬断言：go test  harness 自身（testing 框架、
// -count 重复运行时的运行时驻留）会把进程 RSS 抬高到 7~9MiB，
// 它不是交付物；8MiB 硬门槛由 TestAcceptanceDemo 在全新的
// cmd/ptraceguard 进程上权威执行（该 demo 内部也会失败关闭）。
func TestTicketAcceptance(t *testing.T) {
	rep := RunAcceptance(tLogWriter{t: t})

	for _, c := range rep.Checks {
		if c.Name == memoryCheckName {
			t.Logf("（测试进程内内存观测，仅记录；权威口径见 TestAcceptanceDemo）%s", c.Detail)
			continue
		}
		if !c.OK {
			t.Errorf("验收项未通过：%s —— %s", c.Name, c.Detail)
		}
	}

	// 关键数字的显式断言，防止回放“打印了 PASS 但指标被放宽”。
	if rep.FixedAttackAllowed != 0 {
		t.Fatalf("非授权附加放行=%d，必须为 0", rep.FixedAttackAllowed)
	}
	if rep.FixedAttackDenied != TicketAttachments {
		t.Fatalf("修复后应拒绝全部 %d 次攻击，实际 %d", TicketAttachments, rep.FixedAttackDenied)
	}
	if rep.BoundaryAllowed != TicketAttachments {
		t.Fatalf("同用户不同进程边界放行=%d/%d，发生退化", rep.BoundaryAllowed, TicketAttachments)
	}
	if !rep.LegitCopiesMatch || rep.LegitReads != TicketKeyCopies {
		t.Fatalf("授权路径密钥一致性失败：reads=%d match=%v", rep.LegitReads, rep.LegitCopiesMatch)
	}
	if rep.ConsistencyMismatch != 0 || rep.StormAllowed != 0 {
		t.Fatalf("并发一致性失败：matrixMismatch=%d stormAllowed=%d",
			rep.ConsistencyMismatch, rep.StormAllowed)
	}
	if rep.Latency.Avg > DecisionBudget || rep.Latency.WorstBatchAvg > DecisionBudget {
		t.Fatalf("判定延迟超预算：avg=%s worstBatch=%s budget=%s",
			rep.Latency.Avg, rep.Latency.WorstBatchAvg, DecisionBudget)
	}
}

// repoRootForTest 定位 Go 模块根目录（含 go.mod）。`go test` 运行时
// 测试进程的工作目录是包目录 internal/ptrace，向上两级即模块根；
// 再用 runtime.Caller 的源文件路径兜底。
func repoRootForTest(t *testing.T) string {
	t.Helper()
	if wd, err := os.Getwd(); err == nil {
		root := filepath.Clean(filepath.Join(wd, "..", ".."))
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			return root
		}
	}
	_, file, _, ok := runtime.Caller(0)
	if ok {
		root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			return root
		}
	}
	t.Fatal("无法定位模块根目录（找不到 go.mod）")
	return ""
}

// TestAcceptanceDemo 构建并运行交付的验收程序 cmd/ptraceguard，
// 在全新进程上验证全部六条验收标准（demo 自身对内存/延迟等任一失败
// 都会以退出码 1 结束），并显式解析其 VmRSS 断言 ≤ 8MiB。
// 该测试在 -count=N 与 -race 外层构建下都稳定：每次都是全新的
// 非 race 交付二进制。
func TestAcceptanceDemo(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("环境中没有 go 工具链，跳过交付 demo 子进程验收")
	}
	root := repoRootForTest(t)
	bin := filepath.Join(t.TempDir(), "ptraceguard")

	build := exec.Command("go", "build", "-o", bin, "./cmd/ptraceguard")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("构建 cmd/ptraceguard 失败：%v\n%s", err, out)
	}

	run := exec.Command(bin)
	run.Dir = root
	done := make(chan struct{})
	var out []byte
	var runErr error
	go func() {
		out, runErr = run.CombinedOutput()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		_ = run.Process.Kill()
		t.Fatal("cmd/ptraceguard 运行超时（60s）")
	}
	text := string(out)
	t.Logf("cmd/ptraceguard 输出：\n%s", text)
	if runErr != nil {
		t.Fatalf("cmd/ptraceguard 验收未通过：%v", runErr)
	}
	if !strings.Contains(text, "验收结论：全部通过（ACCEPTANCE PASS）") {
		t.Fatal("demo 未输出 ACCEPTANCE PASS")
	}
	// 显式核对内存行，把 8MiB 门槛钉在交付进程口径上。
	rssRe := regexp.MustCompile(`VmRSS=([0-9]+(?:\.[0-9]+)?) MiB`)
	rssLine := ""
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, memoryCheckName) {
			rssLine = line
			break
		}
	}
	if rssLine == "" {
		t.Fatal("demo 输出中缺少内存验收行")
	}
	m := rssRe.FindStringSubmatch(rssLine)
	if m == nil {
		t.Fatalf("内存行中找不到 VmRSS 数值：%s", rssLine)
	}
	rssMiB, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		t.Fatalf("解析 VmRSS 数值失败：%v（行：%s）", err, rssLine)
	}
	if rssMiB > float64(MemoryBudgetBytes)/1024/1024 {
		t.Fatalf("交付进程 VmRSS=%.2f MiB 超过 8 MiB 预算", rssMiB)
	}
	t.Logf("交付进程内存口径确认：VmRSS=%.2f MiB ≤ 8 MiB", rssMiB)
}

// TestMemoryBudgetReport 是测试进程内的轻量内存诊断：跑一轮同量级
// 判定与读取后报告 RSS。go test harness 自身有固定基线且 -count 重复
// 会抬高驻留，因此这里只设宽松的泄漏兜底天花板（16MiB），
// 严格的 8MiB 验收以 TestAcceptanceDemo 的全新交付进程为准。
func TestMemoryBudgetReport(t *testing.T) {
	g := NewGate(DefaultConfig())
	holder := NewKeyHolder(HolderUID, HolderPID, TicketKey)
	for i := 0; i < TicketAttachments; i++ {
		_, _ = g.Attach(holder, attackCaller(i), false)
	}
	for i := 0; i < TicketKeyCopies; i++ {
		_ = holder.ReadKey()
	}
	runtime.GC()
	debug.FreeOSMemory()
	rss, ok := ResidentMemoryBytes()
	if !ok {
		t.Skip("非 Linux 环境无法读取 VmRSS")
	}
	hwm, _ := PeakResidentMemoryBytes()
	t.Logf("测试进程内 1200 判定 + 300 读取后 VmRSS=%.2f MiB，VmHWM=%.2f MiB（race=%v；严格 8MiB 口径见 TestAcceptanceDemo）",
		float64(rss)/1024/1024, float64(hwm)/1024/1024, raceBuild)
	// 宽松兜底：若测试进程自身驻留超过 16MiB，说明存在异常泄漏或环境问题。
	const harnessCeiling uint64 = 16 << 20
	if !raceBuild && rss > harnessCeiling {
		t.Fatalf("测试进程 VmRSS %.2f MiB 超过兜底天花板 16 MiB", float64(rss)/1024/1024)
	}
}
