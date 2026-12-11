package privdrop

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 量化验收门槛（与题面一致）。
const (
	acceptDropLatencyLimit = time.Millisecond // 降权耗时 ≤ 1ms
	acceptMemoryLimit      = int64(8 << 20)   // 常驻内存 ≤ 8 MiB
)

// 防止编译器优化掉计时/基准循环。
var (
	acceptSinkResult *Result
	acceptSinkObs    Observation
	acceptSinkVerify Verification
	acceptSinkReport ReadReport
)

// 验收 1：降权顺序正确——改组（setgroups/setgid）必须全部先于 setuid，
// 规范序列为 setgroups→setgid→setuid；颠倒、缺步、用户先行一律判错。
func TestAcceptance_OrderCorrectGroupsBeforeUser(t *testing.T) {
	canonical := CanonicalOrder()
	want := []string{StepSetGroups, StepSetGID, StepSetUID}
	if !SameOrder(canonical, want) {
		t.Fatalf("规范顺序应为 %v，实际 %v", want, canonical)
	}

	cases := []struct {
		name  string
		steps []string
		want  bool
	}{
		{"规范三步", []string{"setgroups", "setgid", "setuid"}, true},
		{"骨架两步骤先组后用户", []string{"setgroups", "setuid"}, true},
		{"主组先于用户", []string{"setgid", "setuid"}, true},
		{"组间互换仍安全", []string{"setgid", "setgroups", "setuid"}, true},
		{"事故顺序用户最先", []string{"setuid", "setgroups", "setgid"}, false},
		{"骨架颠倒", []string{"setuid", "setgroups"}, false},
		{"只有用户步骤", []string{"setuid"}, false},
		{"只有组步骤没有用户", []string{"setgroups", "setgid"}, false},
		{"用户后又改组", []string{"setgroups", "setuid", "setgid"}, false},
		{"空序列", nil, false},
	}
	for _, tc := range cases {
		if got := OrderCorrect(tc.steps); got != tc.want {
			t.Errorf("OrderCorrect(%v)=%v， want %v（%s）", tc.steps, got, tc.want, tc.name)
		}
		// 骨架契约不被破坏：Ordered 仍只认 setgroups 严格先于 setuid。
		if tc.name == "骨架两步骤先组后用户" && !Ordered(tc.steps) {
			t.Error("Ordered([setgroups,setuid]) 应保持 true")
		}
		if tc.name == "骨架颠倒" && Ordered(tc.steps) {
			t.Error("Ordered([setuid,setgroups]) 应保持 false")
		}
	}

	// 真实执行记录必须落在规范顺序上，且每步成功。
	c := InitialRootCreds()
	res, err := Drop(c, AppTarget())
	if err != nil {
		t.Fatalf("规范 Drop 不应失败: %v", err)
	}
	if !SameOrder(res.Order, want) {
		t.Fatalf("执行记录顺序 %v 不是规范顺序 %v", res.Order, want)
	}
	for _, s := range res.Steps {
		if !s.OK {
			t.Fatalf("步骤 %s 未成功: %s", s.Name, s.Err)
		}
	}
}

// 验收 2 + 3（事故复现）：旧顺序精确复现 300 次越权读；修复顺序下
// 残留特权为 0、300 次读全部被 DAC 拒绝。
func TestAcceptance_Incident300ReadsAndZeroResidual(t *testing.T) {
	inc := RunIncident()

	// ---- 旧链路：先用户后组、吞错 ----
	leg := inc.Legacy
	if leg.Result.OK {
		t.Fatal("旧链路存在失败步骤（被吞），Result.OK 应为 false")
	}
	failedGroupSteps := 0
	var sawEPERM bool
	for _, s := range leg.Result.Steps {
		if !s.OK && (s.Name == StepSetGroups || s.Name == StepSetGID) {
			failedGroupSteps++
			if containsText(s.Err, "EPERM") {
				sawEPERM = true
			}
		}
	}
	if failedGroupSteps != 2 {
		t.Fatalf("旧链路应有 2 个改组步骤失败，实际 %d：%+v", failedGroupSteps, leg.Result.Steps)
	}
	if !sawEPERM {
		t.Fatalf("改组失败应是 EPERM 语义，步骤记录: %+v", leg.Result.Steps)
	}
	if !errors.Is(leg.Result.FirstError(), ErrPermission) {
		t.Fatalf("FirstError 应可 errors.Is(ErrPermission)，实际 %v", leg.Result.FirstError())
	}
	if leg.Verification.ResidualCount != 3 {
		t.Fatalf("旧链路残留特权应为 3（root-gid + 组0 + 特权组1001），实际 %d: %+v",
			leg.Verification.ResidualCount, leg.Verification.Residual)
	}
	if leg.Verification.OK {
		t.Fatal("旧链路复核不应通过")
	}
	if leg.Reads.Total != IncidentFileCount || leg.Reads.Allowed != IncidentFileCount ||
		leg.Reads.Denied != 0 || leg.Reads.Unauthorized != IncidentFileCount {
		t.Fatalf("旧链路应复现 300/300 越权读，实际 %+v", leg.Reads)
	}
	if len(leg.Reads.UnauthorizedFiles) != IncidentFileCount {
		t.Fatalf("越权文件名清单应为 300，实际 %d", len(leg.Reads.UnauthorizedFiles))
	}

	// ---- 修复链路：先组后用户、严格检查 ----
	fix := inc.Fixed
	if !fix.Result.OK {
		t.Fatalf("修复链路应全部成功: %s", fix.Result.Err)
	}
	if !fix.Verification.OK {
		t.Fatalf("修复后复核应通过，残留=%+v matches=%v regain=%v",
			fix.Verification.Residual, fix.Verification.MatchesTarget, fix.Verification.CanRegainRoot)
	}
	if fix.Verification.ResidualCount != 0 {
		t.Fatalf("残留特权必须为 0，实际 %d: %+v", fix.Verification.ResidualCount, fix.Verification.Residual)
	}
	if fix.Verification.CanRegainRoot {
		t.Fatal("降权后不应还能 setuid(0) 夺回 root")
	}
	if !fix.Verification.MatchesTarget {
		t.Fatalf("最终凭据应与目标一致: %+v", fix.Result.Final)
	}
	if fix.Reads.Allowed != 0 || fix.Reads.Denied != IncidentFileCount || fix.Reads.Unauthorized != 0 {
		t.Fatalf("修复后应 300 次全部拒绝、越权 0，实际 %+v", fix.Reads)
	}
}

// 验收 2 补充：Drop 失败必须显式报错，绝不允许静默带着残留特权继续。
func TestAcceptance_DropFailureIsReported(t *testing.T) {
	// 一个已无特权的普通进程试图 setgroups 到新组：模型必须按真实内核
	// 规则拒绝（EPERM），且 Drop 返回可判定错误。
	c := &Creds{UID: AppUID, GID: AppGID, Groups: []int{AppGID}, Caps: Caps{}}
	before := c.Fingerprint()
	res, err := Drop(c, Target{UID: AppUID, GID: AppGID, Groups: []int{SecretGroupGID}})
	if err == nil {
		t.Fatal("非特权进程改组应失败并返回错误")
	}
	if !errors.Is(err, ErrPermission) {
		t.Fatalf("应包裹 ErrPermission，实际 %v", err)
	}
	if res == nil || res.OK {
		t.Fatalf("失败结果应 OK=false: %+v", res)
	}
	if c.Fingerprint() != before {
		t.Fatalf("失败的 setgroups 不应改变凭据: before=%s after=%s", before, c.Fingerprint())
	}
}

// 验收 4：降权耗时 p95 ≤ 1ms（批量分位口径，与 cmd/privdropcheck 一致）。
func TestAcceptance_DropLatencyUnderOneMillisecond(t *testing.T) {
	const rounds, batch = 501, 100
	samples := make([]float64, 0, rounds)
	var total time.Duration
	for r := 0; r < rounds; r++ {
		start := time.Now()
		for i := 0; i < batch; i++ {
			c := InitialRootCreds()
			res, err := Drop(c, AppTarget())
			if err != nil {
				t.Fatalf("第 %d 轮降权失败: %v", r, err)
			}
			acceptSinkResult = res
		}
		d := time.Since(start)
		total += d
		samples = append(samples, float64(d.Nanoseconds())/float64(batch))
	}
	if acceptSinkResult == nil {
		t.Fatal("计时循环未执行")
	}
	avg := total / (rounds * batch)
	p95 := quantileNS(samples, 0.95)
	p99 := quantileNS(samples, 0.99)
	t.Logf("Drop 端到端（含初始凭据构造）平均 %s，p95 %.0fns（%s），p99 %.0fns；门槛 1ms，余量 %.0f 倍",
		avg, p95, time.Duration(int64(p95))*time.Nanosecond, p99,
		float64(acceptDropLatencyLimit)/p95)
	if avg >= acceptDropLatencyLimit {
		t.Fatalf("平均降权耗时 %s 超过 1ms", avg)
	}
	if time.Duration(int64(p95))*time.Nanosecond >= acceptDropLatencyLimit {
		t.Fatalf("p95 降权耗时 %s 超过 1ms", time.Duration(int64(p95))*time.Nanosecond)
	}

	// 只降一半路径的耗时同样不得退化。
	hs := make([]float64, 0, 201)
	for r := 0; r < 201; r++ {
		start := time.Now()
		for i := 0; i < 50; i++ {
			res, v, _, _, _ := HalfDrop(32)
			acceptSinkResult = res
			acceptSinkVerify = v
		}
		hs = append(hs, float64(time.Since(start).Nanoseconds())/50)
	}
	hp95 := quantileNS(hs, 0.95)
	t.Logf("HalfDrop(32) p95 %.0fns，门槛 1ms", hp95)
	if time.Duration(int64(hp95))*time.Nanosecond >= acceptDropLatencyLimit {
		t.Fatalf("半降边界 p95 %s 超过 1ms", time.Duration(int64(hp95))*time.Nanosecond)
	}
}

// 验收 4（内存）：组件观测集规模与 GC 后活堆均远低于 8MB；进程级
// VmHWM 由 cmd/privdropcheck --resident-probe 独立子进程实测出证。
func TestAcceptance_ResidentMemoryUnder8MB(t *testing.T) {
	const launches = 10000
	files := IncidentFiles()
	policy := IncidentPolicy()
	target := AppTarget()
	obs := make([]Observation, 0, launches)
	for i := 0; i < launches; i++ {
		obs = append(obs, ObserveDrop(i, target, policy, files))
	}
	retained := observationSetBytes(obs)
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("%d 次启动观测集保守保留 %d 字节 = %.3f MiB；GC 后 HeapAlloc=%.3f MiB（上限 8 MiB）",
		launches, retained, float64(retained)/(1<<20), float64(ms.HeapAlloc)/(1<<20))
	if retained >= acceptMemoryLimit {
		t.Fatalf("观测集常驻 %d 字节超过 8MB", retained)
	}
	if int64(ms.HeapAlloc) >= acceptMemoryLimit {
		t.Fatalf("测试进程 GC 后堆 %d 字节超过 8MB", ms.HeapAlloc)
	}
	acceptSinkObs = obs[0]
}

// 验收 5：并发启动观测到的降权结果完全一致（32 worker×250=8000 次），
// 且每次都是残留 0、越权读 0、300 读全拒绝；-race 由 verify 脚本覆盖。
func TestAcceptance_ConcurrentLaunchesConsistent(t *testing.T) {
	files := IncidentFiles()
	policy := IncidentPolicy()
	target := AppTarget()
	const workers, per = 32, 250

	var wg sync.WaitGroup
	var mu sync.Mutex
	fingerprints := make(map[string]int, 1)
	var bad atomic.Int64
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				id := worker*per + i
				obs := ObserveDrop(id, target, policy, files)
				if !obs.OK || obs.ResidualCount != 0 || obs.CanRegainRoot ||
					obs.UnauthorizedRead != 0 || obs.DeniedReads != IncidentFileCount ||
					obs.AllowedReads != 0 {
					bad.Add(1)
					return
				}
				mu.Lock()
				fingerprints[obs.Fingerprint]++
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d 次并发启动观测到不安全/不一致结果", bad.Load())
	}
	if len(fingerprints) != 1 {
		t.Fatalf("并发降权出现 %d 种不同指纹: %+v", len(fingerprints), fingerprints)
	}
	wantFP := (&Creds{UID: AppUID, GID: AppGID, Groups: []int{AppGID}}).Fingerprint()
	if _, ok := fingerprints[wantFP]; !ok {
		t.Fatalf("唯一指纹 %q 不是期望的最终身份指纹 %q", onlyKey(fingerprints), wantFP)
	}
	if fingerprints[wantFP] != workers*per {
		t.Fatalf("指纹计数 %d != %d", fingerprints[wantFP], workers*per)
	}
}

// 验收 6：“只降一半”边界——n=1 的 2 组最小对半、n=32 的 64 组规模对半；
// 恰好保留一半/撤销一半，撤销的特权组（含 1001）清零残留，保留的普通组
// 仍能读其属组文件（不过度降权）；奇数输入拒绝；并发对半结果一致。
func TestAcceptance_HalfDropBoundaryNoDegradation(t *testing.T) {
	// 最小锋利边界：2 个组恰好降一半。
	plan1, policy1, target1, files1 := BuildHalfScenario(1)
	if len(plan1.Current) != 2 || len(plan1.Keep) != 1 || len(plan1.Drop) != 1 {
		t.Fatalf("n=1 场景应为 2 组对半: %+v", plan1)
	}
	if plan1.Keep[0] != HalfKeepBase || plan1.Drop[0] != SecretGroupGID {
		t.Fatalf("n=1 分区不符合预期: keep=%v drop=%v", plan1.Keep, plan1.Drop)
	}
	keep, drop, err := SplitExactHalf(plan1.Current, map[int]bool{SecretGroupGID: true})
	if err != nil || len(keep) != 1 || len(drop) != 1 || drop[0] != SecretGroupGID {
		t.Fatalf("SplitExactHalf 最小边界失败: keep=%v drop=%v err=%v", keep, drop, err)
	}
	res1, v1, _, _, _ := HalfDrop(1)
	if res1 == nil || !res1.OK || !v1.OK || v1.ResidualCount != 0 {
		t.Fatalf("n=1 半降应成功且残留 0: res=%+v v=%+v", res1, v1)
	}
	if got := res1.Final.Groups; len(got) != 1 || got[0] != HalfKeepBase {
		t.Fatalf("半降后辅助组应恰好为保留半边 [2000]，实际 %v", got)
	}
	secretDecision := DecideRead(res1.Final, files1[0], policy1, target1)
	keptDecision := DecideRead(res1.Final, files1[1], policy1, target1)
	if secretDecision.Allowed {
		t.Fatalf("撤销的特权组文件必须拒绝，却被 %s 放行", secretDecision.Source)
	}
	if !keptDecision.Allowed || keptDecision.Source != ReadGroup || keptDecision.ViaResidual {
		t.Fatalf("保留半边的属组文件应经普通组正常读取: %+v", keptDecision)
	}

	// 规模边界：64 组 = 32/32。
	plan32, policy32, target32, _ := BuildHalfScenario(32)
	if len(plan32.Current) != 64 || len(plan32.Keep) != 32 || len(plan32.Drop) != 32 {
		t.Fatalf("n=32 应为 64 组 32/32 对半: keep=%d drop=%d current=%d",
			len(plan32.Keep), len(plan32.Drop), len(plan32.Current))
	}
	res32, v32, _, _, _ := HalfDrop(32)
	if !res32.OK || !v32.OK || v32.ResidualCount != 0 {
		t.Fatalf("n=32 半降失败: resOK=%v verify=%+v", res32.OK, v32)
	}
	if !intSliceEqualSorted(res32.Final.Groups, plan32.Keep) {
		t.Fatalf("最终组集合必须恰为保留半边: got=%v want=%v", res32.Final.Groups, plan32.Keep)
	}
	// 撤销半边的每个特权组都不得残留在最终凭据中。
	finalSet := map[int]bool{}
	for _, g := range res32.Final.Groups {
		finalSet[g] = true
	}
	for _, g := range plan32.Drop {
		if finalSet[g] {
			t.Fatalf("撤销组 %d 残留在降权结果中", g)
		}
	}
	_ = policy32
	_ = target32

	// 非恰好一半的边界输入必须被显式拒绝，而不是静默按某一侧截断。
	if _, _, err := SplitExactHalf([]int{1000, 1001, 2000}, map[int]bool{1001: true}); !errors.Is(err, ErrNotHalf) {
		t.Fatalf("3 组 1/2 划分应返回 ErrNotHalf，实际 %v", err)
	}
	if _, _, err := SplitExactHalf([]int{1000, 1001}, map[int]bool{9999: true}); !errors.Is(err, ErrNotHalf) {
		t.Fatalf("撤销集合含组外 GID 应返回 ErrNotHalf，实际 %v", err)
	}

	// 并发半降：相同输入的观测指纹必须全部一致（-race 下验证）。
	const workers, per = 16, 100
	var wg sync.WaitGroup
	var mu sync.Mutex
	fps := map[string]int{}
	var bad atomic.Int64
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < per; i++ {
				res, v, _, _, _ := HalfDrop(16)
				if !res.OK || !v.OK || v.ResidualCount != 0 {
					bad.Add(1)
					return
				}
				mu.Lock()
				fps[res.Final.Fingerprint()]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 || len(fps) != 1 {
		t.Fatalf("并发半降不一致: bad=%d fingerprints=%d", bad.Load(), len(fps))
	}

	// 边界性能：2000 次 n=1 半降平均必须远低于 1ms。
	start := time.Now()
	for i := 0; i < 2000; i++ {
		res, v, _, _, _ := HalfDrop(1)
		acceptSinkResult = res
		acceptSinkVerify = v
	}
	if avg := time.Since(start) / 2000; avg >= acceptDropLatencyLimit {
		t.Fatalf("半降边界平均耗时 %s 超过 1ms", avg)
	}
}

// ---- 基准：热路径零/低分配，保证延迟与常驻内存稳定 ----

func BenchmarkDropCanonical(b *testing.B) {
	b.ReportAllocs()
	var sink *Result
	for i := 0; i < b.N; i++ {
		c := InitialRootCreds()
		res, err := Drop(c, AppTarget())
		if err != nil {
			b.Fatal(err)
		}
		sink = res
	}
	acceptSinkResult = sink
}

func BenchmarkVerifyFixed(b *testing.B) {
	policy := IncidentPolicy()
	target := AppTarget()
	c := (&Creds{UID: AppUID, GID: AppGID, Groups: []int{AppGID}})
	k := NewKernel()
	b.ReportAllocs()
	var v Verification
	for i := 0; i < b.N; i++ {
		v = Verify(*c, target, policy, k)
	}
	acceptSinkVerify = v
}

func BenchmarkSimulateReads300(b *testing.B) {
	files := IncidentFiles()
	policy := IncidentPolicy()
	target := AppTarget()
	c := InitialRootCreds()
	if _, err := Drop(c, target); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	var rep ReadReport
	for i := 0; i < b.N; i++ {
		rep = SimulateReads(*c, files, policy, target, false)
	}
	acceptSinkReport = rep
}

func BenchmarkHalfDropBoundary(b *testing.B) {
	b.ReportAllocs()
	var sink *Result
	for i := 0; i < b.N; i++ {
		res, _, _, _, _ := HalfDrop(32)
		sink = res
	}
	acceptSinkResult = sink
}

// ---- 测试辅助 ----

func quantileNS(samples []float64, q float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	sorted := append([]float64(nil), samples...)
	sortFloat64s(sorted)
	idx := int(float64(len(sorted)-1) * q)
	return sorted[idx]
}

func sortFloat64s(xs []float64) {
	for i := 1; i < len(xs); i++ {
		for j := i; j > 0 && xs[j-1] > xs[j]; j-- {
			xs[j-1], xs[j] = xs[j], xs[j-1]
		}
	}
}

func containsText(s, sub string) bool {
	return len(s) >= len(sub) && indexText(s, sub) >= 0
}

func indexText(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func onlyKey(m map[string]int) string {
	for k := range m {
		return k
	}
	return ""
}

func intSliceEqualSorted(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	aa := append([]int(nil), a...)
	bb := append([]int(nil), b...)
	sortInts(aa)
	sortInts(bb)
	for i := range aa {
		if aa[i] != bb[i] {
			return false
		}
	}
	return true
}

// observationSetBytes 保守估算观测日志的常驻字节：结构体 + 指纹字符串 +
// 组切片后备数组（不含 map 开销，已偏保守）。
func observationSetBytes(obs []Observation) int64 {
	var total int64
	for i := range obs {
		o := obs[i]
		total += int64(sizeofObservation)
		total += int64(len(o.Fingerprint))
		total += int64(cap(o.Groups)) * 8
	}
	return total
}

const sizeofObservation = 160 // 含字符串/切片头与各标量的保守上界
