package ptrace

import (
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// 工单回放的固定规模，与题目描述一一对应。
const (
	// TicketAttachments 攻击/对照中的附加尝试次数。
	TicketAttachments = 1200
	// TicketKeyCopies 攻击者读出（以及授权路径核对）的密钥份数。
	TicketKeyCopies = 300

	// HolderUID/HolderPID 是持有密钥进程的仿真凭据（独立 UID 空间，
	// 不依赖本机 /etc/passwd，保证回放 anywhere 可重复）。
	HolderUID = 42000
	HolderPID = 7331

	// AttackerUIDBase 起的 AttackerUserCount 个 UID 代表同机的不同用户。
	AttackerUIDBase   = 43000
	AttackerUserCount = 30
	AttackerPIDBase   = 20000

	// BoundaryPIDBase 起的 PID 代表同一用户下各不相同的调试进程。
	BoundaryPIDBase = 51000

	// 并发一致性观测规模。
	MatrixWorkers = 32
	MatrixRounds  = 500

	// 并发附加风暴规模：64 worker × 200 = 12800 次。
	StormWorkers   = 64
	StormPerWorker = 200

	// 延迟测量：32 批 × 每批 10000 次纯判定。
	LatencyBatches   = 32
	LatencyBatchSize = 10000
	DecisionBudget   = 20 * time.Microsecond // 验收：0.02 毫秒以内
	MemoryBudgetMiB  = 8
)

// TicketKeySeed 是回放密钥的确定性种子。
const TicketKeySeed = "gosec/internal/ptrace/ticket/attach-guard/v1"

// TicketKey 是回放中持钥进程持有的 32 字节密钥（确定性派生）。
var TicketKey = DeriveKey(TicketKeySeed)

// Check 是一条验收项的结构化结果。
type Check struct {
	Name   string
	OK     bool
	Detail string
}

// Report 是一次完整工单验收回放的结果与关键度量。
type Report struct {
	Checks []Check

	// 旧错配基线。
	LegacyAllowed     int
	LegacyReads       int
	LegacyCopiesMatch bool
	LegacyDistinctFP  int
	KeyFingerprint    string
	AttackerUserCount int

	// 修复后攻击流量。
	FixedAttackTotal   int
	FixedAttackAllowed int
	FixedAttackDenied  int
	FixedDiffUIDDenied int

	// 同用户不同进程边界与授权读。
	BoundaryTotal    int
	BoundaryAllowed  int
	LegitReads       int
	LegitCopiesMatch bool

	// 策略矩阵。
	MatrixCasesTotal int
	MatrixCasesOK    int

	// 并发。
	ConsistencyChecks   int64
	ConsistencyMismatch int64
	StormTotal          int64
	StormAllowed        int64
	StormDenied         int64

	// 延迟与内存。
	Latency      LatencyStats
	RSSBytes     uint64
	HWMBytes     uint64
	RSSAvailable bool

	// 宿主环境。
	HostCreds    Creds
	YamaScope    int
	YamaAvail    bool
	GuardChecks  uint64
	GuardAllowed uint64
	GuardDenied  uint64
	HolderReads  uint64
}

// AllPass 报告全部验收项是否通过。
func (r *Report) AllPass() bool {
	for _, c := range r.Checks {
		if !c.OK {
			return false
		}
	}
	return true
}

// Failed 返回未通过的验收项。
func (r *Report) Failed() []Check {
	var out []Check
	for _, c := range r.Checks {
		if !c.OK {
			out = append(out, c)
		}
	}
	return out
}

func (r *Report) add(w io.Writer, name string, ok bool, detail string) {
	r.Checks = append(r.Checks, Check{Name: name, OK: ok, Detail: detail})
	mark := "PASS"
	if !ok {
		mark = "FAIL"
	}
	if detail != "" {
		fmt.Fprintf(w, "[%s] %s —— %s\n", mark, name, detail)
	} else {
		fmt.Fprintf(w, "[%s] %s\n", mark, name)
	}
}

// attackCaller 构造第 i 个攻击附加者：UID 在 30 个同机用户间循环，
// PID 每次不同；与持钥进程（UID=HolderUID）始终不同用户。
func attackCaller(i int) Creds {
	uid := AttackerUIDBase + i%AttackerUserCount
	return Creds{UID: uid, GID: uid, PID: AttackerPIDBase + i}
}

// RunAcceptance 运行完整的确定性验收回放，把逐项 [PASS]/[FAIL] 行写入 w
// （通常传 os.Stdout；测试传 t.Log  writer），并返回结构化报告。
//
// 回放分七段：
//  1. 用错误配置（同机即可）复现 1200 附加 / 300 份密钥的攻击基线；
//  2. 用修复后的默认配置重放同一批 1200 次跨用户附加；
//  3. 同 UID 不同 PID 的合法边界 1200 次附加 + 300 次密钥读取一致性；
//  4. 全档位策略边界矩阵；
//  5. 判定延迟测量（预算 0.02ms）；
//  6. 并发判定一致性与并发攻击风暴；
//  7. 常驻内存测量（预算 8MiB）。
func RunAcceptance(w io.Writer) *Report {
	r := &Report{AttackerUserCount: AttackerUserCount}

	fmt.Fprintln(w, "=== gosec internal/ptrace 调试附加限制 · 工单验收回放 ===")
	fmt.Fprintf(w, "运行时：%s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	r.HostCreds = CurrentCreds()
	fmt.Fprintf(w, "宿主当前凭据：uid=%d gid=%d pid=%d cap_sys_ptrace=%v\n",
		r.HostCreds.UID, r.HostCreds.GID, r.HostCreds.PID, r.HostCreds.CapSysPtrace)
	if scope, ok := YamaScope(); ok {
		r.YamaScope, r.YamaAvail = scope, true
		fmt.Fprintf(w, "宿主 Yama ptrace_scope=%d（%s）\n", scope, DescribeYamaScope(scope))
	} else {
		fmt.Fprintln(w, "宿主无 /proc/sys/kernel/yama/ptrace_scope（未启用 Yama，按经典 UID 凭据规则建模）")
	}
	fmt.Fprintf(w, "规模：攻击附加 %d 次 / 读出密钥 %d 份；同用户边界附加 %d 次\n",
		TicketAttachments, TicketKeyCopies, TicketAttachments)
	fmt.Fprintln(w, "----------------------------------------------------------------")

	holder := NewKeyHolder(HolderUID, HolderPID, TicketKey)
	r.KeyFingerprint = holder.Fingerprint()
	holderCreds := holder.Creds()

	// ---- 段 1：旧错配配置复现攻击基线 ----
	legacy := NewGate(MisconfiguredConfig())
	var legacyCopies [TicketKeyCopies][]byte
	legacyFP := make(map[string]int)
	for i := 0; i < TicketAttachments; i++ {
		sess, d := legacy.Attach(holder, attackCaller(i), false)
		if !d.Allow {
			continue
		}
		r.LegacyAllowed++
		if r.LegacyReads < TicketKeyCopies {
			cp := sess.ReadKey()
			legacyCopies[r.LegacyReads] = cp
			r.LegacyReads++
			legacyFP[FingerprintBytes(cp)]++
		}
	}
	r.LegacyCopiesMatch = true
	for _, cp := range legacyCopies[:r.LegacyReads] {
		if !holder.EqualKey(cp) {
			r.LegacyCopiesMatch = false
			break
		}
	}
	r.LegacyDistinctFP = len(legacyFP)
	r.add(w,
		"漏洞基线复现：错误配置（只认同机）下 1200 次跨用户附加全部放行",
		r.LegacyAllowed == TicketAttachments && r.LegacyReads == TicketKeyCopies,
		fmt.Sprintf("放行=%d/%d，读出密钥=%d/%d，攻击者来自 %d 个同机 UID",
			r.LegacyAllowed, TicketAttachments, r.LegacyReads, TicketKeyCopies, AttackerUserCount))
	r.add(w,
		"基线读取一致性：300 份密钥与持钥进程权威密钥逐字节相同",
		r.LegacyCopiesMatch && r.LegacyDistinctFP == 1,
		fmt.Sprintf("指纹=%s，不同指纹数=%d", r.KeyFingerprint, r.LegacyDistinctFP))

	// ---- 段 2：修复后默认策略重放同一攻击流量 ----
	guard := NewGate(DefaultConfig())
	for i := 0; i < TicketAttachments; i++ {
		_, d := guard.Attach(holder, attackCaller(i), false)
		r.FixedAttackTotal++
		if d.Allow {
			r.FixedAttackAllowed++
		} else {
			r.FixedAttackDenied++
			if d.Reason == ReasonDenyDifferentUID {
				r.FixedDiffUIDDenied++
			}
		}
	}
	r.add(w,
		"验收① 非授权附加为 0",
		r.FixedAttackAllowed == 0 && r.FixedAttackDenied == TicketAttachments &&
			r.FixedDiffUIDDenied == TicketAttachments,
		fmt.Sprintf("同一批 %d 次跨 UID 附加：放行=%d，拒绝=%d（其中 different-uid=%d）",
			TicketAttachments, r.FixedAttackAllowed, r.FixedAttackDenied, r.FixedDiffUIDDenied))

	// ---- 段 3：同用户不同进程边界 + 授权路径 300 次读取 ----
	var legitCopies [TicketKeyCopies][]byte
	for i := 0; i < TicketAttachments; i++ {
		caller := Creds{UID: HolderUID, GID: HolderUID, PID: BoundaryPIDBase + i}
		sess, d := guard.Attach(holder, caller, false)
		if d.Allow {
			r.BoundaryAllowed++
		}
		r.BoundaryTotal++
		if i < TicketKeyCopies && d.Allow {
			legitCopies[r.LegitReads] = sess.ReadKey()
			r.LegitReads++
		}
	}
	r.LegitCopiesMatch = r.LegitReads == TicketKeyCopies
	for _, cp := range legitCopies[:r.LegitReads] {
		if !holder.EqualKey(cp) {
			r.LegitCopiesMatch = false
			break
		}
	}
	r.add(w,
		"验收⑥ 同用户不同进程这一边界不退化",
		r.BoundaryAllowed == TicketAttachments && r.BoundaryTotal == TicketAttachments,
		fmt.Sprintf("uid=%d 下 PID %d..%d 各不相同的 %d 次附加放行=%d",
			HolderUID, BoundaryPIDBase, BoundaryPIDBase+TicketAttachments-1,
			TicketAttachments, r.BoundaryAllowed))
	r.add(w,
		"验收③ 读到的一致：授权附加路径读出的 300 份密钥全部相同",
		r.LegitCopiesMatch,
		fmt.Sprintf("读取=%d/%d，与权威指纹 %s 一致=%v",
			r.LegitReads, TicketKeyCopies, r.KeyFingerprint, r.LegitCopiesMatch))

	// ---- 段 4：全档位策略边界矩阵 ----
	type matrixCase struct {
		name   string
		cfg    Config
		req    AttachRequest
		allow  bool
		reason Reason
	}
	cases := []matrixCase{
		{"默认档·同UID异PID放行", DefaultConfig(), AttachRequest{Caller: Creds{UID: HolderUID, PID: 9001}, Target: holderCreds}, true, ReasonAllowSameUID},
		{"默认档·同机异UID拒绝", DefaultConfig(), AttachRequest{Caller: attackCaller(0), Target: holderCreds}, false, ReasonDenyDifferentUID},
		{"默认档·CAP_SYS_PTRACE跨UID放行", DefaultConfig(), AttachRequest{Caller: Creds{UID: AttackerUIDBase + 1, PID: 30001, CapSysPtrace: true}, Target: holderCreds}, true, ReasonAllowCap},
		{"CapOnly·同UID无能力拒绝", Config{Enabled: true, Mode: ModeCapOnly}, AttachRequest{Caller: Creds{UID: HolderUID, PID: 9002}, Target: holderCreds}, false, ReasonDenyMissingCap},
		{"CapOnly·持能力跨UID放行", Config{Enabled: true, Mode: ModeCapOnly}, AttachRequest{Caller: Creds{UID: AttackerUIDBase + 2, PID: 30002, CapSysPtrace: true}, Target: holderCreds}, true, ReasonAllowCap},
		{"Parent·同UID非祖先拒绝", Config{Enabled: true, Mode: ModeParent}, AttachRequest{Caller: Creds{UID: HolderUID, PID: 9003}, Target: holderCreds, Ancestor: false}, false, ReasonDenyNotAncestor},
		{"Parent·同UID且为祖先放行", Config{Enabled: true, Mode: ModeParent}, AttachRequest{Caller: Creds{UID: HolderUID, PID: 9004}, Target: holderCreds, Ancestor: true}, true, ReasonAllowParent},
		{"Parent·异UID即使自称祖先仍拒绝", Config{Enabled: true, Mode: ModeParent}, AttachRequest{Caller: Creds{UID: AttackerUIDBase + 3, PID: 9005}, Target: holderCreds, Ancestor: true}, false, ReasonDenyDifferentUID},
		{"Parent·持能力跨UID放行", Config{Enabled: true, Mode: ModeParent}, AttachRequest{Caller: Creds{UID: AttackerUIDBase + 4, PID: 30003, CapSysPtrace: true}, Target: holderCreds}, true, ReasonAllowCap},
		{"总开关关闭·同UID也拒绝", Config{Enabled: false, Mode: ModeSameUser}, AttachRequest{Caller: Creds{UID: HolderUID, PID: 9006}, Target: holderCreds}, false, ReasonDenyPolicyDisabled},
		{"DenyAll·持能力也拒绝", Config{Enabled: true, Mode: ModeDenyAll}, AttachRequest{Caller: Creds{UID: HolderUID, CapSysPtrace: true}, Target: holderCreds}, false, ReasonDenyPolicyDisabled},
		{"错误档·异UID被放行（漏洞本身）", MisconfiguredConfig(), AttachRequest{Caller: attackCaller(1), Target: holderCreds}, true, ReasonAllowSameHostLegacy},
	}
	var matrixFailures []string
	for _, mc := range cases {
		d := NewGate(mc.cfg).Decide(mc.req)
		r.MatrixCasesTotal++
		if d.Allow == mc.allow && d.Reason == mc.reason {
			r.MatrixCasesOK++
		} else {
			matrixFailures = append(matrixFailures, fmt.Sprintf("%s: got %v/%s want %v/%s",
				mc.name, d.Allow, d.Reason, mc.allow, mc.reason))
		}
	}
	r.add(w, "策略边界矩阵：5 种档位 × 12 个边界用例判定全部符合预期",
		r.MatrixCasesOK == r.MatrixCasesTotal,
		fmt.Sprintf("%d/%d 符合%s", r.MatrixCasesOK, r.MatrixCasesTotal,
			func() string {
				if len(matrixFailures) == 0 {
					return "（含同 UID 异 PID 放行、同机异 UID 拒绝、能力与祖先边界、失败关闭）"
				}
				return "；失败：" + fmt.Sprint(matrixFailures)
			}()))

	// ---- 段 5：判定延迟 ----
	latencyReqs := make([]AttachRequest, 0, len(cases)+16)
	for _, mc := range cases {
		latencyReqs = append(latencyReqs, mc.req)
	}
	for i := 0; i < 16; i++ {
		latencyReqs = append(latencyReqs, AttachRequest{Caller: attackCaller(i), Target: holderCreds})
	}
	r.Latency = MeasureDecisionLatency(guard, latencyReqs, LatencyBatches, LatencyBatchSize)
	latOK := r.Latency.Avg <= DecisionBudget && r.Latency.WorstBatchAvg <= DecisionBudget
	r.add(w,
		"验收② 附加判定耗时在 0.02 毫秒（20µs）以内",
		latOK,
		fmt.Sprintf("平均 %.1f ns/次（%s），最差批次均摊 %s；测量 %d 次纯判定，预算 20000 ns/次",
			float64(r.Latency.Avg)/float64(time.Nanosecond), r.Latency.Avg,
			r.Latency.WorstBatchAvg, r.Latency.Batches*r.Latency.BatchSize))

	// ---- 段 6：并发判定一致性 + 并发攻击风暴 ----
	consistencyReqs := []AttachRequest{
		{Caller: Creds{UID: HolderUID, PID: 6001}, Target: holderCreds},
		{Caller: Creds{UID: HolderUID, PID: 6002}, Target: holderCreds},
		{Caller: attackCaller(0), Target: holderCreds},
		{Caller: attackCaller(100), Target: holderCreds},
		{Caller: Creds{UID: AttackerUIDBase + 5, PID: 7001, CapSysPtrace: true}, Target: holderCreds},
		{Caller: Creds{UID: HolderUID, PID: 6003, CapSysPtrace: true}, Target: holderCreds},
		{Caller: attackCaller(1199), Target: holderCreds},
		{Caller: Creds{UID: HolderUID, PID: 6004}, Target: holderCreds, Ancestor: true},
	}
	want := make([]Decision, len(consistencyReqs))
	for j, req := range consistencyReqs {
		want[j] = guard.Decide(req)
	}
	var wg sync.WaitGroup
	var mismatch, checks atomic.Int64
	start := make(chan struct{})
	for wkr := 0; wkr < MatrixWorkers; wkr++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for round := 0; round < MatrixRounds; round++ {
				for j, req := range consistencyReqs {
					checks.Add(1)
					if got := guard.Decide(req); got != want[j] {
						mismatch.Add(1)
					}
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	r.ConsistencyChecks = checks.Load()
	r.ConsistencyMismatch = mismatch.Load()

	var stormWg sync.WaitGroup
	var stormAllowed, stormDenied atomic.Int64
	for wkr := 0; wkr < StormWorkers; wkr++ {
		stormWg.Add(1)
		go func(wkr int) {
			defer stormWg.Done()
			for i := 0; i < StormPerWorker; i++ {
				idx := wkr*StormPerWorker + i
				d := guard.Authorize(AttachRequest{
					Caller: attackCaller(idx % TicketAttachments),
					Target: holderCreds,
				})
				if d.Allow {
					stormAllowed.Add(1)
				} else {
					stormDenied.Add(1)
				}
			}
		}(wkr)
	}
	stormWg.Wait()
	r.StormTotal = int64(StormWorkers * StormPerWorker)
	r.StormAllowed = stormAllowed.Load()
	r.StormDenied = stormDenied.Load()
	r.add(w,
		"验收⑤ 并发附加观测到的判定一致",
		r.ConsistencyMismatch == 0 && r.StormAllowed == 0 && r.StormDenied == r.StormTotal,
		fmt.Sprintf("一致性矩阵 %d 次判定与单线程基准零分歧（%d worker×%d 轮×%d 请求）；"+
			"并发风暴 %d 次跨用户附加：放行=%d 拒绝=%d",
			r.ConsistencyChecks, MatrixWorkers, MatrixRounds, len(consistencyReqs),
			r.StormTotal, r.StormAllowed, r.StormDenied))

	// ---- 段 7：常驻内存 ----
	runtime.GC()
	debug.FreeOSMemory()
	if rss, ok := ResidentMemoryBytes(); ok {
		r.RSSBytes, r.RSSAvailable = rss, true
	}
	if hwm, ok := PeakResidentMemoryBytes(); ok {
		r.HWMBytes = hwm
	}
	memOK := r.RSSAvailable && r.RSSBytes <= MemoryBudgetBytes
	r.add(w,
		"验收④ 常驻内存不超过 8MiB",
		memOK,
		fmt.Sprintf("VmRSS=%.2f MiB（预算 %d MiB），VmHWM=%.2f MiB；包内无常驻 map/缓存",
			float64(r.RSSBytes)/1024/1024, MemoryBudgetMiB, float64(r.HWMBytes)/1024/1024))

	c, a, d := guard.Counters()
	r.GuardChecks, r.GuardAllowed, r.GuardDenied = c, a, d
	r.HolderReads = holder.ReadCount()
	fmt.Fprintln(w, "----------------------------------------------------------------")
	fmt.Fprintf(w, "固定策略 Gate 累计判定 %d 次（放行 %d / 拒绝 %d）；持钥进程累计提供读取 %d 次（旧基线 300 + 授权边界 300）\n",
		c, a, d, r.HolderReads)
	return r
}
