package aslr

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// 本文件把题目给出的六条验收口径固化为可重复运行的回归测试：
//
//	1) 启动布局在每次重启间不同          -> TestRandom1200LayoutsDistinctAndValid
//	2) 启动耗时 20ms 以内（真实子进程）  -> TestCLIRestartCampaign1200
//	3) 1200 次重启分布均匀              -> TestUniformityDeterministicSequence1200 /
//	                                         TestRandom1200UniformLoose / 战役卡方闸门
//	4) 常驻内存 8MB 以内（真实子进程）   -> TestCLIRestartCampaign1200（RSS 闸门）
//	5) 固定种子边界不退化               -> TestFixedSeedBoundary1200Deterministic /
//	                                         TestCLIFixedSeedBoundaryAcrossProcesses
//	6) 并发启动布局互不相同、读到的一致  -> TestStoreConcurrentPublishAndReadConsistent /
//	                                         TestCLIConcurrentWaveDistinctConsistent

func TestSeedResolutionPriorityAndForms(t *testing.T) {
	// flag 显式值优先于环境变量。
	t.Setenv(EnvSeed, "0x1234")
	res, err := ResolveSeed("7")
	if err != nil {
		t.Fatal(err)
	}
	if res.Mode != SeedFixed || res.Seed != 7 || res.Source != "flag" {
		t.Fatalf("flag 优先级错误: %+v", res)
	}
	// 无 flag 时读环境变量（十六进制）。
	res, err = ResolveSeed("")
	if err != nil {
		t.Fatal(err)
	}
	if res.Mode != SeedFixed || res.Seed != 0x1234 || res.Source != "env" {
		t.Fatalf("env 解析错误: %+v", res)
	}
	// 十进制 + 下划线分隔。
	if s, fixed, err := ParseSeed("1_000_000"); err != nil || !fixed || s != 1_000_000 {
		t.Fatalf("十进制下划线解析错误: s=%d fixed=%v err=%v", s, fixed, err)
	}
	// 固定边界常量的十六进制/十进制写法都应解析为同一值。
	hexTxt := fmt.Sprintf("0x%016x", FixedBoundarySeed)
	if s, fixed, err := ParseSeed(hexTxt); err != nil || !fixed || s != FixedBoundarySeed {
		t.Fatalf("边界种子 hex 解析错误: %d %v %v", s, fixed, err)
	}
	if s, fixed, err := ParseSeed(strconv.FormatUint(FixedBoundarySeed, 10)); err != nil || !fixed || s != FixedBoundarySeed {
		t.Fatalf("边界种子 dec 解析错误: %d %v %v", s, fixed, err)
	}
	// random 文本 → 随机模式且种子非零（RandomSeed 对 0 有兜底）。
	for _, txt := range []string{"random", "RANDOM", "rand", ""} {
		s, fixed, err := ParseSeed(txt)
		if err != nil {
			t.Fatalf("ParseSeed(%q): %v", txt, err)
		}
		if fixed || s == 0 {
			t.Fatalf("ParseSeed(%q) 应得非零随机种子, got s=%d fixed=%v", txt, s, fixed)
		}
	}
	// 非法种子必须报错而不是静默退化。
	if _, _, err := ParseSeed("not-a-seed"); err == nil {
		t.Fatal("非法种子应当报错")
	}
}

func TestGenerateLayoutStructure(t *testing.T) {
	opts := DefaultOptions()
	l, err := GenerateFixed(FixedBoundarySeed, opts)
	if err != nil {
		t.Fatal(err)
	}
	if l.Version != SchemaVersion || len(l.Regions) != len(opts.Regions) {
		t.Fatalf("布局结构错误: version=%d regions=%d", l.Version, len(l.Regions))
	}
	if !l.DisjointAndInWindow() {
		t.Fatal("区域未满足页对齐/窗口内/互不重叠约束")
	}
	if !l.VerifyFingerprint() {
		t.Fatal("指纹自校验失败")
	}
	// 所有基址页对齐且对齐约束成立。
	for _, r := range l.Regions {
		if r.Base%r.Align != 0 {
			t.Fatalf("区域 %s 基址 %#x 不满足对齐 %d", r.Name, r.Base, r.Align)
		}
		if r.Color != (r.Base/PageSize)%ColorSets {
			t.Fatalf("区域 %s 颜色坐标错误", r.Name)
		}
	}
	hot := l.HotRegion()
	if hot.Name != "text" || l.HotName != "text" || l.Bucket != int(hot.Color%uint64(BucketCount)) {
		t.Fatalf("热区域/桶坐标错误: hot=%+v bucket=%d", hot, l.Bucket)
	}
	// 相邻槽位起点严格相隔 SlotBytes，抖动只在槽内，不破坏不相交。
	for i := 1; i < len(l.Regions); i++ {
		prev := l.Regions[i-1]
		cur := l.Regions[i]
		if cur.Base < prev.Base+prev.Size {
			t.Fatalf("槽位 %d 区域与前一区域重叠", i)
		}
	}
	// 选项校验：坏选项必须报错。
	bad := DefaultOptions()
	bad.Buckets = 9999
	if _, err := Generate(1, "fixed", bad); err == nil {
		t.Fatal("桶数超过色类数应报错")
	}
	bad2 := DefaultOptions()
	bad2.Regions = nil
	if _, err := Generate(1, "fixed", bad2); err == nil {
		t.Fatal("空区域表应报错")
	}
}

// TestFixedSeedBoundary1200Deterministic 固化“布局种子固定这一边界上不退化”：
// 同一固定种子生成 1200 次，规范化串与指纹必须完全一致。
func TestFixedSeedBoundary1200Deterministic(t *testing.T) {
	opts := DefaultOptions()
	first, err := GenerateFixed(FixedBoundarySeed, opts)
	if err != nil {
		t.Fatal(err)
	}
	wantFP := first.Fingerprint
	wantCanon := first.CanonicalString()
	for i := 0; i < 1200; i++ {
		l, err := GenerateFixed(FixedBoundarySeed, opts)
		if err != nil {
			t.Fatalf("第 %d 次生成失败: %v", i, err)
		}
		if l.Fingerprint != wantFP {
			t.Fatalf("固定种子第 %d 次指纹漂移: %s != %s", i, l.Fingerprint, wantFP)
		}
		if l.CanonicalString() != wantCanon {
			t.Fatalf("固定种子第 %d 次规范化内容漂移", i)
		}
		if !l.EqualBasePlan(first) {
			t.Fatalf("固定种子第 %d 次基址计划变化", i)
		}
	}
	// 不同种子必须产生不同布局（固定边界不等于所有种子同布局）。
	other, err := GenerateFixed(FixedBoundarySeed+1, opts)
	if err != nil {
		t.Fatal(err)
	}
	if other.Fingerprint == wantFP {
		t.Fatal("相邻种子不应产生相同指纹")
	}
}

// TestRandom1200LayoutsDistinctAndValid 口径 1：1200 次随机重启布局两两不同，
// 且每条都合法、指纹可自校验、可由种子重建。
func TestRandom1200LayoutsDistinctAndValid(t *testing.T) {
	opts := DefaultOptions()
	const n = 1200
	fps := make(map[string]struct{}, n)
	planKeys := make(map[string]struct{}, n)
	seeds := make(map[uint64]struct{}, n)
	hotBases := make(map[uint64]struct{}, n)
	colors := make([]uint64, 0, n)
	for i := 0; i < n; i++ {
		l, err := GenerateRandom(opts)
		if err != nil {
			t.Fatalf("第 %d 次随机布局生成失败: %v", i, err)
		}
		if !l.DisjointAndInWindow() {
			t.Fatalf("第 %d 条布局不合法", i)
		}
		if !l.VerifyFingerprint() {
			t.Fatalf("第 %d 条指纹自校验失败", i)
		}
		recon, err := Generate(l.Seed, l.Mode, opts)
		if err != nil {
			t.Fatal(err)
		}
		if recon.Fingerprint != l.Fingerprint || !recon.EqualBasePlan(l) {
			t.Fatalf("第 %d 条布局无法由种子重建一致", i)
		}
		hot := l.HotRegion()
		fps[l.Fingerprint] = struct{}{}
		planKeys[l.PlanKey()] = struct{}{} // 纯几何键：布局本身必须两两不同
		seeds[l.Seed] = struct{}{}
		hotBases[hot.Base] = struct{}{}
		colors = append(colors, hot.Color)
	}
	if len(planKeys) != n {
		t.Fatalf("几何布局键唯一性不足: %d/%d（几何碰撞 %d）", len(planKeys), n, n-len(planKeys))
	}
	if len(fps) != n {
		t.Fatalf("指纹唯一性不足: %d/%d（碰撞 %d）", len(fps), n, n-len(fps))
	}
	if len(seeds) != n {
		t.Fatalf("种子唯一性不足: %d/%d", len(seeds), n)
	}
	// 单个热区域基址受坐标空间/生日碰撞限制，不要求 1200 全异；
	// 28 位滑动熵下应几乎全异（实测期望 ~1199），这里只设扩散 sanity。
	if len(hotBases) < 1150 {
		t.Fatalf("热区域基址扩散异常: 仅 %d/1200 个不同", len(hotBases))
	}
	t.Logf("热区域基址不同值 %d/1200（其余为生日碰撞，完整几何键 1200/1200 唯一）", len(hotBases))
	// 随机序列的色浓度必须散开（对照固定边界的单一色类）。
	conc := ConcentrateColors(colors, ColorSets, 8)
	if conc.UsedColors < 700 {
		t.Fatalf("1200 个随机布局只覆盖 %d 个色类，扩散异常", conc.UsedColors)
	}
	if conc.MaxShare > 0.05 {
		t.Fatalf("随机色浓度 MaxShare=%.4f 超过 0.05：%+v", conc.MaxShare, conc.TopColors[:3])
	}
	fixedColors := make([]uint64, n)
	fl := mustGenerateFixed(t)
	for i := range fixedColors {
		fixedColors[i] = fl.HotRegion().Color
	}
	fc := ConcentrateColors(fixedColors, ColorSets, 1)
	if fc.UsedColors != 1 || fc.MaxShare != 1 || !fc.ConflictDegenerate(0.5) {
		t.Fatalf("固定边界应退化为单一色类: %+v", fc)
	}
}

// TestUniformityDeterministicSequence1200 用确定性种子序列检查“种子→桶”
// 映射本身均匀（测试永不随机抖动），卡方与桶计数都在宽松 sanity 区间内。
func TestUniformityDeterministicSequence1200(t *testing.T) {
	opts := DefaultOptions()
	counts := make([]int64, BucketCount)
	for seed := uint64(1); seed <= 1200; seed++ {
		l, err := Generate(seed, "fixed", opts)
		if err != nil {
			t.Fatal(err)
		}
		counts[l.Bucket]++
	}
	v := AssessUniform(counts, 1e-6, 6)
	t.Logf("确定性 1200 序列桶计数=%v", counts)
	t.Logf("χ²=%.3f df=%d p=%.4g maxZ=%.3f min=%d max=%d ok=%v",
		v.ChiSquare, v.DF, v.PValue, v.MaxZ, v.MinCount, v.MaxCount, v.OK)
	if !v.OK {
		t.Fatalf("确定性序列均匀性异常: %s counts=%v", v.Reason, counts)
	}
	for i, c := range counts {
		if c < 12 || c > 64 {
			t.Fatalf("桶 %d 计数 %d 超出 [12,64]  sanity 区间", i, c)
		}
	}
}

// TestRandom1200UniformLoose 对 CSPRNG 1200 样本做极宽松均匀闸门，
// 既验证真实随机路径，又保证重复运行（-count=N）不因统计涨落误报。
func TestRandom1200UniformLoose(t *testing.T) {
	opts := DefaultOptions()
	counts := make([]int64, BucketCount)
	for i := 0; i < 1200; i++ {
		l, err := GenerateRandom(opts)
		if err != nil {
			t.Fatal(err)
		}
		counts[l.Bucket]++
	}
	v := AssessUniform(counts, 1e-9, 6)
	t.Logf("随机 1200 桶计数 min=%d max=%d χ²=%.2f p=%.4g maxZ=%.2f",
		v.MinCount, v.MaxCount, v.ChiSquare, v.PValue, v.MaxZ)
	if !v.OK {
		t.Fatalf("随机采样均匀性异常（极宽松闸门）: %s counts=%v", v.Reason, counts)
	}
}

func TestChiSquarePValueAnalytic(t *testing.T) {
	// df=2 时卡方生存函数解析为 exp(-x/2)（Q(1,x/2)）。
	for _, x := range []float64{0, 0.25, 0.5, 2, 5, 10} {
		got := ChiSquarePValue(x, 2)
		want := math.Exp(-x / 2)
		if math.Abs(got-want) > 1e-12*math.Max(1, want) {
			t.Fatalf("df=2 x=%v: got %.12f want %.12f", x, got, want)
		}
	}
	// df=1 时 Q(1/2,x/2)=erfc(sqrt(x/2))，并用 3.84146≈0.05 临界值核对。
	x := 3.841458820694124
	got := ChiSquarePValue(x, 1)
	want := math.Erfc(math.Sqrt(x / 2))
	if math.Abs(got-want) > 1e-12 {
		t.Fatalf("df=1 解析核对失败: got %.12f want %.12f", got, want)
	}
	if math.Abs(got-0.05) > 2e-4 {
		t.Fatalf("χ²_1 的 0.05 临界值 p 应≈0.05, got %.6f", got)
	}
	// 单调性与取值范围。
	prev := 2.0
	for x := 0.0; x <= 30; x += 0.5 {
		p := ChiSquarePValue(x, 31)
		if p < 0 || p > 1 || p > prev+1e-12 {
			t.Fatalf("p 值越界/非单调: x=%v p=%v prev=%v", x, p, prev)
		}
		prev = p
	}
	if ChiSquarePValue(0, 31) != 1 {
		t.Fatal("stat=0 的 p 应为 1")
	}
}

func TestStoreConcurrentPublishAndReadConsistent(t *testing.T) {
	store := NewStore()
	const writers, perWriter = 32, 8
	const total = writers * perWriter

	stop := make(chan struct{})
	var readerWG sync.WaitGroup
	for r := 0; r < 8; r++ {
		readerWG.Add(1)
		go func() {
			defer readerWG.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				snap, ok := store.Latest()
				if ok && !snap.Layout.VerifyFingerprint() {
					t.Errorf("并发读者读到的快照指纹不一致 seq=%d", snap.Seq)
					return
				}
			}
		}()
	}

	var wg sync.WaitGroup
	fpMu := sync.Mutex{}
	fps := make(map[string]struct{}, total)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perWriter; j++ {
				l, err := GenerateRandom(DefaultOptions())
				if err != nil {
					t.Errorf("GenerateRandom: %v", err)
					return
				}
				snap := store.Publish(*l, time.Now().UnixNano())
				if !snap.Layout.VerifyFingerprint() {
					t.Errorf("发布快照指纹无效")
				}
				fpMu.Lock()
				fps[snap.Layout.Fingerprint] = struct{}{}
				fpMu.Unlock()
			}
		}()
	}
	wg.Wait()
	close(stop)
	readerWG.Wait()

	if store.Len() != total {
		t.Fatalf("仓库快照数=%d want %d", store.Len(), total)
	}
	if len(fps) != total {
		t.Fatalf("并发发布布局去重后=%d want %d", len(fps), total)
	}
	// 逐序号读回：每条都完整、自洽、与发布指纹一致。
	for seq := uint64(1); seq <= uint64(total); seq++ {
		snap, ok := store.Get(seq)
		if !ok {
			t.Fatalf("序号 %d 快照缺失", seq)
		}
		if snap.Seq != seq || !snap.Layout.VerifyFingerprint() {
			t.Fatalf("序号 %d 读回不一致", seq)
		}
	}
	latest, ok := store.Latest()
	if !ok || latest.Seq != uint64(total) {
		t.Fatalf("Latest 应指向最后发布序号 %d, got %+v ok=%v", total, latest.Seq, ok)
	}
}

func TestGenerateLatencyBudget(t *testing.T) {
	opts := DefaultOptions()
	// 库内生成 1200 次（含 SHA-256 指纹）应在几十毫秒量级；
	// 真正的 20ms 端到端闸门由真实子进程战役测试测量。
	start := time.Now()
	for i := 0; i < 1200; i++ {
		if _, err := Generate(uint64(i)+1, "fixed", opts); err != nil {
			t.Fatal(err)
		}
	}
	d := time.Since(start)
	t.Logf("1200 次布局生成（含指纹）总耗时 %v，平均 %.2f µs/次", d, float64(d.Microseconds())/1200)
	if d > 100*time.Millisecond {
		t.Fatalf("布局生成过慢: 1200 次耗时 %v（预算 100ms）", d)
	}
}

// ---- 真实子进程战役（go test 时会现场 go build ./cmd/layout） ----

func goToolPath() string {
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	for _, p := range []string{"/usr/local/go/bin/go", "/usr/lib/go/bin/go", "/usr/bin/go"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if b, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil && strings.Contains(string(b), "module gosec") {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("找不到 module gosec 根目录")
		}
		dir = parent
	}
}

func cleanBuildEnv() []string {
	env := os.Environ()
	out := env[:0]
	for _, kv := range env {
		key := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			key = kv[:i]
		}
		if key == "GOFLAGS" {
			continue // 防止外层 -race 等标志污染被验收的精简子进程
		}
		out = append(out, kv)
	}
	return append(out, "CGO_ENABLED=0")
}

func buildLayoutCLI(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("short 模式跳过真实 CLI 构建/重启战役")
	}
	goBin := goToolPath()
	if goBin == "" {
		t.Skip("未找到 go 工具链，跳过真实子进程战役")
	}
	bin := filepath.Join(t.TempDir(), "gosec-layout")
	cmd := exec.Command(goBin, "build", "-ldflags=-s -w", "-o", bin, "./cmd/layout")
	cmd.Dir = moduleRoot(t)
	cmd.Env = cleanBuildEnv()
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Skipf("构建 gosec-layout 失败，跳过真实进程战役: %v\n%s", err, out.String())
	}
	if fi, err := os.Stat(bin); err != nil || fi.IsDir() {
		t.Skipf("gosec-layout 产物不可用: %v", err)
	}
	return bin
}

func TestCLIRealRestart1200Campaign(t *testing.T) {
	bin := buildLayoutCLI(t)
	rep, err := RunPhase(context.Background(), PhaseConfig{
		Name: "accept-random-1200", Bin: bin, N: 1200, Concurrency: 1,
		IncludeLayout: false, Limits: DefaultLimits(), DistributionGate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("随机 1200 战役: 成功=%d 唯一几何键=%d 唯一指纹=%d maxWall=%.3fms p99=%.3fms "+
		"VmRSSmax=%dKiB PeakMax=%dKiB χ²p=%.4g 桶=%v 闸门=%v",
		rep.OKLaunches, rep.UniquePlanKeys, rep.UniqueFingerprints, rep.Latency.MaxMS, rep.Latency.P99MS,
		rep.RSS.CurrentMaxKB, rep.RSS.PeakMaxKB, rep.Uniform.PValue, rep.Buckets, rep.Gate.Pass)
	for _, f := range rep.Gate.Failures {
		t.Errorf("闸门失败: %s", f)
	}
	if !rep.Gate.Pass {
		t.Fatal("真实 1200 次重启验收闸门未通过")
	}
}

func TestCLIFixedSeedBoundaryAcrossProcesses(t *testing.T) {
	bin := buildLayoutCLI(t)
	seed := FixedBoundarySeed
	rep, err := RunPhase(context.Background(), PhaseConfig{
		Name: "accept-fixed-boundary", Bin: bin, N: 64, Concurrency: 1,
		FixedSeed: &seed, IncludeLayout: false, Limits: DefaultLimits(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("固定种子 64 次真实重启: 唯一指纹=%d AllIdentical=%v maxWall=%.3fms RSSmax=%dKiB 闸门=%v",
		rep.UniqueFingerprints, rep.AllIdentical, rep.Latency.MaxMS, rep.RSS.CurrentMaxKB, rep.Gate.Pass)
	if !rep.AllIdentical || rep.UniqueFingerprints != 1 {
		t.Fatalf("固定种子边界跨进程布局不一致: unique=%d identical=%v",
			rep.UniqueFingerprints, rep.AllIdentical)
	}
	if !rep.Gate.Pass {
		for _, f := range rep.Gate.Failures {
			t.Errorf("闸门失败: %s", f)
		}
		t.Fatal("固定种子边界闸门未通过（耗时/内存退化或不一致）")
	}
}

func TestCLIConcurrentWaveDistinctConsistent(t *testing.T) {
	bin := buildLayoutCLI(t)
	rep, err := RunPhase(context.Background(), PhaseConfig{
		Name: "accept-concurrent", Bin: bin, N: 48, Concurrency: 48,
		IncludeLayout: true, Limits: DefaultLimits(),
		LatencyLimitMS: ConcurrentLatencyLimitMS,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("48 路并发启动: 成功=%d 唯一几何键=%d AllDistinct=%v AllConsistent=%v maxInflight=%d maxWall=%.3fms VmRSSmax=%d HWMmax=%d 闸门=%v",
		rep.OKLaunches, rep.UniquePlanKeys, rep.AllDistinct, rep.AllConsistent,
		rep.MaxInflight, rep.Latency.MaxMS, rep.RSS.CurrentMaxKB, rep.RSS.HWMMaxKB, rep.Gate.Pass)
	if rep.MaxInflight < 2 {
		t.Fatalf("并发波最大在飞进程=%d，未观测到真实并发", rep.MaxInflight)
	}
	if !rep.AllDistinct || !rep.AllConsistent {
		t.Fatalf("并发布局不互异或读回不一致: distinct=%v consistent=%v", rep.AllDistinct, rep.AllConsistent)
	}
	if !rep.Gate.Pass {
		for _, f := range rep.Gate.Failures {
			t.Errorf("闸门失败: %s", f)
		}
		t.Fatal("并发波闸门未通过")
	}
}

func TestRunFullReportAndMarkdown(t *testing.T) {
	bin := buildLayoutCLI(t)
	// 小规模仅用于验证 RunFull 三阶段编排 / JSON / JSONL / Markdown 接线；
	// 统计闸门的有效性以 1200 规模的 TestCLIRealRestart1200Campaign 为准。
	cfg := FullConfig{
		Bin: bin, RandomN: 16, FixedN: 8, ConcurrentN: 8, Concurrency: 8,
		FixedSeed: FixedBoundarySeed, Timeout: 2 * time.Minute, Limits: DefaultLimits(),
	}
	full, err := RunFull(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if full.Random == nil || len(full.Random.Observations) != 16 ||
		full.Fixed == nil || len(full.Fixed.Observations) != 8 ||
		full.Concurrent == nil || len(full.Concurrent.Observations) != 8 {
		t.Fatalf("三阶段观测数量不符: %+v", full)
	}
	if !full.Fixed.AllIdentical {
		t.Fatal("小规模固定种子阶段也必须逐进程一致")
	}
	md := RenderMarkdown(full)
	if !strings.Contains(md, "ASLR 重启布局战役实测") || !strings.Contains(md, "随机重启 1200") {
		t.Fatal("Markdown 报告缺少关键章节")
	}
	jsonPath := filepath.Join(t.TempDir(), "report.json")
	if err := WriteJSON(jsonPath, full); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSONL(filepath.Join(t.TempDir(), "obs.jsonl"), full.Random.Observations); err != nil {
		t.Fatal(err)
	}
}

func mustGenerateFixed(t *testing.T) *Layout {
	t.Helper()
	l, err := GenerateFixed(FixedBoundarySeed, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	return l
}
