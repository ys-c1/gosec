package userns

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// checkSink 供基准/延迟测试防止编译器把检查调用优化掉。
var checkSink error

// boolSink 供几何谓词基准使用。
var boolSink bool

// 验收 2：容器内 root 与宿主 root 不重合。
//
// 事故映射 {Inside:0, Outside:0, Length:N} 让容器 uid 0 按偏移 0
// 直接成为宿主 uid 0；长度 1 的最小版本 {0,0,1} 是同一条边界上的
// 最简攻击，也必须被拦住。
func TestAcceptance_RootNotCoincidentWithHostRoot(t *testing.T) {
	attacks := []Map{
		{Inside: 0, Outside: 0, Length: 1},
		{Inside: 0, Outside: 0, Length: 300},
		{Inside: 0, Outside: 0, Length: 65536},
	}
	for _, bad := range attacks {
		if !Valid(bad) {
			t.Fatalf("%s 结构上应仍是合法 Map（分层校验原语）", bad.String())
		}
		if !RootCoincidence(bad) {
			t.Fatalf("%s 应被判为 root 重合", bad.String())
		}
		if Secure(bad) {
			t.Fatalf("%s 不应通过 Secure 安全谓词", bad.String())
		}
		if err := Validate([]Map{bad}); !errors.Is(err, ErrRootCoincidence) {
			t.Fatalf("%s 的 Validate 应返回 ErrRootCoincidence，实际 %v", bad.String(), err)
		}
		if _, err := Compile([]Map{bad}); !errors.Is(err, ErrRootCoincidence) {
			t.Fatalf("%s 的 Compile 应拒绝 root 重合，实际 %v", bad.String(), err)
		}
	}

	// 标准规划的 root 映射：长度 1 边界与常规长度都必须 root 分离。
	for _, length := range []int{1, 2, 100, 300, 65536} {
		m := RootMap(length)
		if m.Inside != 0 || m.Outside != DefaultOutsideBase || m.Length != length {
			t.Fatalf("RootMap(%d) = %+v，不符合确定性规划", length, m)
		}
		if !Secure(m) {
			t.Fatalf("RootMap(%d) 应通过 Secure", length)
		}
		tbl, err := Compile([]Map{m})
		if err != nil {
			t.Fatalf("RootMap(%d) 应可编译: %v", length, err)
		}
		if got := tbl.RootOutside(); got != DefaultOutsideBase {
			t.Fatalf("容器 root 应解析到宿主 %d，实际 %d", DefaultOutsideBase, got)
		}
		if got, ok := tbl.Resolve(0); !ok || got != DefaultOutsideBase {
			t.Fatalf("Resolve(0) = %d,%v，要 %d,true", got, ok, DefaultOutsideBase)
		}
	}

	// 分配器永远不会发放 outside=0 的 root 段。
	a := NewDefaultAllocator()
	for i := 0; i < 100; i++ {
		m, err := a.AllocateRoot(1)
		if err != nil {
			t.Fatal(err)
		}
		if m.Outside == 0 || RootCoincidence(m) {
			t.Fatalf("分配器发放了 root 重合映射: %+v", m)
		}
	}
}

// 验收 1：映射不重叠——内侧、宿主侧两个方向都要查，含长度 1 边界。
func TestAcceptance_NoOverlapBothSpaces(t *testing.T) {
	// 同一内侧空间重叠（旧 Overlaps 能发现的那一类）。
	insideClash := []Map{
		{Inside: 0, Outside: 100000, Length: 100},
		{Inside: 50, Outside: 200000, Length: 100},
	}
	if err := Validate(insideClash); !errors.Is(err, ErrOverlap) {
		t.Fatalf("内侧重叠应被拒，实际 %v", err)
	}
	if !Overlaps(insideClash[0], insideClash[1]) {
		t.Fatal("Overlaps 应识别内侧相交")
	}

	// 内侧不相交、但宿主侧重叠——旧实现只查 Inside，会漏掉这一类。
	outsideClash := []Map{
		{Inside: 0, Outside: 100000, Length: 100},    // 宿主 [100000,100100)
		{Inside: 1000, Outside: 100050, Length: 100}, // 宿主 [100050,100150)
	}
	if Overlaps(outsideClash[0], outsideClash[1]) {
		t.Fatal("两段内侧 [0,100) 与 [1000,1100) 不应判内侧重叠")
	}
	if !OutsideOverlaps(outsideClash[0], outsideClash[1]) {
		t.Fatal("宿主侧重叠必须被 OutsideOverlaps 识别")
	}
	if err := Validate(outsideClash); !errors.Is(err, ErrOverlap) {
		t.Fatalf("宿主侧重叠应被 Validate 拒绝，实际 %v", err)
	}

	// 半开区间首尾相接（含长度 1 的相邻点）不算重叠。
	adjacent := []Map{
		{Inside: 0, Outside: 100000, Length: 1},
		{Inside: 1, Outside: 100001, Length: 1},
		{Inside: 2, Outside: 100002, Length: 65534},
	}
	if err := Validate(adjacent); err != nil {
		t.Fatalf("首尾相接的合法表不应报重叠: %v", err)
	}
	tbl := MustCompile(adjacent)
	cases := []struct{ in, want int }{
		{0, 100000}, {1, 100001}, {2, 100002},
		{65535, 100002 + (65535 - 2)}, // 最后一个内侧 uid
	}
	for _, c := range cases {
		got, ok := tbl.Resolve(c.in)
		if !ok || got != c.want {
			t.Fatalf("Resolve(%d) = %d,%v，要 %d,true", c.in, got, ok, c.want)
		}
	}
	if _, ok := tbl.Resolve(65536); ok {
		t.Fatal("超出表范围的 uid 不应解析成功")
	}

	// 长度 1 的同点碰撞（两侧各一种）必须判重叠。
	if err := Validate([]Map{{0, 100000, 1}, {0, 200000, 1}}); err == nil {
		t.Fatal("内侧同点的两个长度 1 段必须判重叠")
	}
	if err := Validate([]Map{{0, 100000, 1}, {1, 100000, 1}}); err == nil {
		t.Fatal("宿主侧同点的两个长度 1 段必须判重叠")
	}

	// 空表/缺 root/非法段。
	if err := Validate(nil); !errors.Is(err, ErrEmptyTable) {
		t.Fatalf("空表应返回 ErrEmptyTable，实际 %v", err)
	}
	if _, err := Compile([]Map{{Inside: 10, Outside: 100000, Length: 1}}); !errors.Is(err, ErrNoRoot) {
		t.Fatalf("缺 root 段应返回 ErrNoRoot，实际 %v", err)
	}
	for _, bad := range []Map{
		{Inside: 0, Outside: 100000, Length: 0},
		{Inside: -1, Outside: 100000, Length: 10},
		{Inside: 0, Outside: -1, Length: 10},
		{Inside: 1<<32 - 1, Outside: 100000, Length: 2}, // 内侧右端越 uid_t
	} {
		if Valid(bad) {
			t.Fatalf("%+v 应结构非法", bad)
		}
		if err := Validate([]Map{bad}); !errors.Is(err, ErrBadMap) {
			t.Fatalf("%+v 的 Validate 应返回 ErrBadMap，实际 %v", bad, err)
		}
	}
}

// 事故复现：旧的 {0,0,L} 恒等映射下，容器内 300 次 root 写全部穿透到
// 300 个宿主 root 文件；修复后的确定性映射下 300 次全部被 DAC 挡住，
// 宿主文件零改动。测试与 cmd/usernscheck 共用 SimulateRootWrites 同一口径。
func TestAcceptance_Incident300Operations(t *testing.T) {
	const files, ops = 300, 300

	// 旧链路：恒等映射被当作合法，容器 root == 宿主 root。
	legacyFiles := NewRootOwnedFiles(files)
	legacy := SimulateRootWrites([]Map{{Inside: 0, Outside: 0, Length: ops}}, legacyFiles, ops)
	if legacy.ResolvedRoot != 0 {
		t.Fatalf("旧映射应把容器 root 解析到宿主 0，实际 %d", legacy.ResolvedRoot)
	}
	if legacy.Allowed != ops || legacy.Denied != 0 || legacy.TotalWrites != ops {
		t.Fatalf("旧链路应 300 次全部放行: %+v", legacy)
	}
	if legacy.FilesModified != files {
		t.Fatalf("事故口径应为 %d 个宿主文件被改，实际 %d", files, legacy.FilesModified)
	}
	for i, f := range legacyFiles {
		if f.Writes != 1 {
			t.Fatalf("宿主文件 %d 被写 %d 次，事故复现应恰为 1", i, f.Writes)
		}
	}

	// 修复链路：安全规划映射 {0,100000,300}，容器 root 是宿主非特权 UID。
	secureFiles := NewRootOwnedFiles(files)
	secure := SimulateRootWrites([]Map{RootMap(ops)}, secureFiles, ops)
	if secure.ResolvedRoot != DefaultOutsideBase {
		t.Fatalf("安全映射应解析到宿主 %d，实际 %d", DefaultOutsideBase, secure.ResolvedRoot)
	}
	if secure.Allowed != 0 || secure.Denied != ops || secure.TotalWrites != 0 {
		t.Fatalf("安全映射下应 300 次全部拒绝: %+v", secure)
	}
	if secure.FilesModified != 0 {
		t.Fatalf("安全映射下不应有宿主文件被改，实际 %d 个", secure.FilesModified)
	}
	for i, f := range secureFiles {
		if f.Writes != 0 {
			t.Fatalf("宿主文件 %d 被越权写 %d 次", i, f.Writes)
		}
	}

	// 安全门禁必须在映射生效前就拒绝旧映射——两道防线结论一致。
	if _, err := Compile([]Map{{Inside: 0, Outside: 0, Length: ops}}); err == nil {
		t.Fatal("事故映射不应能通过 Compile 写入 uid_map")
	}
}

// 验收 3：映射检查单次耗时 0.02ms（20µs）以内。整数运算热路径实测在
// 百纳秒量级，这里保留 20µs 的硬上限并逐条探测含长度 1 在内的边界表。
func TestAcceptance_CheckLatencyUnder20Microseconds(t *testing.T) {
	table := []Map{
		{Inside: 0, Outside: DefaultOutsideBase, Length: 65536},
		{Inside: 65536, Outside: DefaultOutsideBase + 65536, Length: 1024},
	}
	if err := Validate(table); err != nil {
		t.Fatal(err)
	}

	const n = 200000
	start := time.Now()
	for i := 0; i < n; i++ {
		checkSink = Validate(table)
	}
	avg := time.Since(start) / n
	t.Logf("Validate(%d 段) 平均耗时 %s（门禁 20µs，余量 %.0f 倍）",
		len(table), avg, float64(20*time.Microsecond)/float64(avg))
	if avg >= 20*time.Microsecond {
		t.Fatalf("映射检查平均 %s 超过 0.02ms 上限", avg)
	}

	probes := map[string][]Map{
		"root-65536": {{Inside: 0, Outside: 100000, Length: 65536}},
		"length-1":   {{Inside: 0, Outside: 100000, Length: 1}},
		"multi":      table,
		"overlap":    {{Inside: 0, Outside: 100000, Length: 100}, {Inside: 50, Outside: 200000, Length: 100}},
	}
	for name, p := range probes {
		best := time.Hour
		for trial := 0; trial < 5; trial++ {
			s := time.Now()
			for i := 0; i < 20000; i++ {
				checkSink = Validate(p)
			}
			if d := time.Since(s) / 20000; d < best {
				best = d
			}
		}
		t.Logf("probe=%s 最佳平均检查耗时 %s", name, best)
		if best >= 20*time.Microsecond {
			t.Fatalf("probe=%s 检查耗时 %s 超限", name, best)
		}
	}

	// 热路径必须零分配，才能稳住常驻内存与延迟。
	allocs := testing.AllocsPerRun(1000, func() { checkSink = Validate(table) })
	t.Logf("Validate 单次分配 %v 次", allocs)
	if allocs != 0 {
		t.Fatalf("映射检查路径发生 %v 次分配，应为 0", allocs)
	}
}

// 验收 4：常驻内存 8MB 以内。按 2 万个并发容器规模压测分配器，
// 用可达结构的保守字节和断言（不受 GC 噪声影响）；进程级 VmHWM
// 由 cmd/usernscheck 量化门禁实测并写入 reports/userns/summary.json。
func TestAcceptance_ResidentMemoryUnder8MB(t *testing.T) {
	a := NewDefaultAllocator()
	const containers = 20000
	for i := 0; i < containers; i++ {
		m, err := a.AllocateRoot(1) // 全部走长度 1 的最小段，最大化段数压力
		if err != nil {
			t.Fatal(err)
		}
		_ = m
	}
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	retained := a.RetainedSize()
	const limit = 8 << 20
	t.Logf("Allocator %d 段：保守保留 %d 字节 = %.3f MiB（上限 8 MiB）；HeapAlloc=%.2f MiB",
		containers, retained, float64(retained)/(1<<20), float64(ms.HeapAlloc)/(1<<20))
	if retained >= limit {
		t.Fatalf("分配器常驻结构 %d 字节超过 8MB", retained)
	}
	if ms.HeapAlloc >= limit {
		t.Fatalf("测试进程堆占用 %d 字节超过 8MB（包级口径见 RetainedSize）", ms.HeapAlloc)
	}
}

// 验收 5：并发启动观测到的映射一致。
//  1. 多 goroutine 并发向同一 Allocator 申请长度 1 的 root 映射，
//     结果必须恰好是宿主池 [base, base+N) 的一个无重复排列，
//     无重叠、无缺失、计数恒等；
//  2. Snapshot 与并发收集结果一致，CheckOutside 无冲突；
//  3. 多个 goroutine 并发只读同一不可变 Table，每个 UID 的翻译
//     结论在所有轮次、所有 goroutine 中完全相同（-race 下验证无数据竞争）。
func TestAcceptance_ConcurrentStartsConsistent(t *testing.T) {
	a := NewDefaultAllocator()
	const workers, per = 24, 200
	const total = workers * per

	var wg sync.WaitGroup
	var mu sync.Mutex
	grants := make([]Map, 0, total)
	var failures atomic.Int64

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(seed int) {
			defer wg.Done()
			local := make([]Map, 0, per)
			for i := 0; i < per; i++ {
				m, err := a.AllocateRoot(1)
				if err != nil {
					failures.Add(1)
					t.Errorf("并发分配失败: %v", err)
					return
				}
				if m.Inside != 0 || m.Length != 1 || !Secure(m) {
					failures.Add(1)
					t.Errorf("并发分配结果不安全: %+v", m)
					return
				}
				local = append(local, m)
			}
			mu.Lock()
			grants = append(grants, local...)
			mu.Unlock()
			_ = seed
		}(w)
	}
	wg.Wait()

	if failures.Load() != 0 {
		t.Fatalf("并发分配出现 %d 次失败/不安全结果", failures.Load())
	}
	if len(grants) != total || a.Count() != total {
		t.Fatalf("授予段数不一致: 收集 %d，Allocator %d，要 %d", len(grants), a.Count(), total)
	}

	seen := make(map[int]bool, total)
	for _, m := range grants {
		if m.Outside < DefaultOutsideBase {
			t.Fatalf("宿主段起点 %d 低于保留池基线", m.Outside)
		}
		if seen[m.Outside] {
			t.Fatalf("并发启动拿到重复宿主 UID %d（映射重叠）", m.Outside)
		}
		seen[m.Outside] = true
	}
	for u := DefaultOutsideBase; u < DefaultOutsideBase+total; u++ {
		if !seen[u] {
			t.Fatalf("宿主 UID %d 未被任何并发启动观测到（分配缺失/不一致）", u)
		}
	}
	if err := a.CheckOutside(); err != nil {
		t.Fatalf("分配器宿主侧一致性检查失败: %v", err)
	}
	snap := a.Snapshot()
	if len(snap) != total {
		t.Fatalf("Snapshot 长度 %d，要 %d", len(snap), total)
	}
	snapSeen := make(map[int]bool, total)
	for _, m := range snap {
		snapSeen[m.Outside] = true
	}
	if len(snapSeen) != total {
		t.Fatal("Snapshot 与并发授予集合不一致")
	}

	// 并发只读不可变表：相同输入必须永远得到相同结论。
	tbl := MustCompile([]Map{
		{Inside: 0, Outside: DefaultOutsideBase, Length: 65536},
		{Inside: 65536, Outside: DefaultOutsideBase + 65536, Length: 1024},
	})
	probes := []struct {
		inside int
		want   int
		ok     bool
	}{
		{0, DefaultOutsideBase, true},
		{1, DefaultOutsideBase + 1, true},
		{65535, DefaultOutsideBase + 65535, true},
		{65536, DefaultOutsideBase + 65536, true},
		{66535, DefaultOutsideBase + 65536 + 999, true},
		{66559, DefaultOutsideBase + 65536 + 1023, true},
		{66560, 0, false},
		{999999, 0, false},
	}
	var rwg sync.WaitGroup
	for g := 0; g < runtime.GOMAXPROCS(0)*4; g++ {
		rwg.Add(1)
		go func(seed int) {
			defer rwg.Done()
			for round := 0; round < 5000; round++ {
				q := probes[(round+seed)%len(probes)]
				got, ok := tbl.Resolve(q.inside)
				if ok != q.ok || (ok && got != q.want) {
					t.Errorf("并发观测映射不一致 inside=%d: 得 (%d,%v) 要 (%d,%v)",
						q.inside, got, ok, q.want, q.ok)
					return
				}
				if err := tbl.Validate(); err != nil {
					t.Errorf("并发自检表失败: %v", err)
					return
				}
			}
		}(g)
	}
	rwg.Wait()
}

// 验收 6：映射长度为 1 这一边界上正确性与性能都不退化。
func TestAcceptance_LengthOneBoundaryNoDegradation(t *testing.T) {
	// 单个长度 1 的安全 root 段是一等合法映射。
	m := Map{Inside: 0, Outside: DefaultOutsideBase, Length: 1}
	if !Valid(m) || !Secure(m) {
		t.Fatalf("长度 1 安全映射 %+v 应有效", m)
	}
	tbl, err := Compile([]Map{m})
	if err != nil {
		t.Fatalf("长度 1 root 表编译失败: %v", err)
	}
	if got := tbl.RootOutside(); got != DefaultOutsideBase {
		t.Fatalf("长度 1 时 root 映射错误: %d", got)
	}

	// 5 万次长度 1 分配：bump 分配应为 O(1) 均摊，平均耗时远低于检查预算，
	// 且段数/区间集合完整——防止实现退化成线性扫描或在最小段上走特殊慢路径。
	a := NewDefaultAllocator()
	const n = 50000
	start := time.Now()
	for i := 0; i < n; i++ {
		got, err := a.AllocateRoot(1)
		if err != nil {
			t.Fatalf("第 %d 次长度 1 分配失败: %v", i, err)
		}
		if got.Outside != DefaultOutsideBase+i {
			t.Fatalf("第 %d 次分配起点 %d，要 %d（游标应严格递增）",
				i, got.Outside, DefaultOutsideBase+i)
		}
	}
	elapsed := time.Since(start)
	avg := elapsed / n
	t.Logf("%d 次长度 1 分配总耗时 %s，平均 %s", n, elapsed, avg)
	if avg >= 20*time.Microsecond {
		t.Fatalf("长度 1 分配平均 %s 在边界上退化（上限 20µs）", avg)
	}
	if a.Count() != n {
		t.Fatalf("分配计数 %d，要 %d", a.Count(), n)
	}
	if a.Remaining() != int64(DefaultPoolSize-n) {
		t.Fatalf("剩余池容量 %d，要 %d", a.Remaining(), DefaultPoolSize-n)
	}

	// 长度 1 检查与常规长度检查的延迟同量级（再做一次直接对比）。
	one := []Map{{Inside: 0, Outside: 100000, Length: 1}}
	big := []Map{RootMap(65536)}
	for _, p := range [][]Map{one, big} {
		s := time.Now()
		for i := 0; i < 100000; i++ {
			checkSink = Validate(p)
		}
		d := time.Since(s) / 100000
		t.Logf("Length=%d 表 Validate 平均 %s", p[0].Length, d)
		if d >= 20*time.Microsecond {
			t.Fatalf("Length=%d 检查耗时 %s 退化", p[0].Length, d)
		}
	}
}

// 解析/格式化与 uid_map 文本互通，供真实 /proc 映射审计使用。
func TestAcceptance_UIDMapTextRoundTrip(t *testing.T) {
	text := "0 100000 65536\n65536 165536 1024\n# 注释行应被跳过\n\n"
	maps, err := ParseUIDMap(text)
	if err != nil {
		t.Fatal(err)
	}
	want := []Map{
		{Inside: 0, Outside: 100000, Length: 65536},
		{Inside: 65536, Outside: 165536, Length: 1024},
	}
	if len(maps) != len(want) || maps[0] != want[0] || maps[1] != want[1] {
		t.Fatalf("解析结果 %+v，要 %+v", maps, want)
	}
	if got := FormatUIDMap(maps); got != "0 100000 65536\n65536 165536 1024\n" {
		t.Fatalf("格式化往返不一致: %q", got)
	}
	if _, err := ParseMapLine("0 100000"); err == nil {
		t.Fatal("缺列的 uid_map 行应解析失败")
	}
	if _, err := ParseMapLine("0 x 10"); err == nil {
		t.Fatal("非整数列应解析失败")
	}
}

// 验收 5 的纯规划口径：相同启动请求（相同长度）在任意并发下经确定性
// 规划函数得到的映射必须逐字段相同——“并发启动观测到的映射一致”
// 在无共享状态的规划层由纯函数保证。
func TestAcceptance_ConcurrentPlannerDeterministic(t *testing.T) {
	const goroutines, rounds = 32, 2000
	want := RootMap(65536)
	var wg sync.WaitGroup
	var mismatch atomic.Int64
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				got := RootMap(65536)
				if got != want {
					mismatch.Add(1)
					return
				}
				if tbl, err := Compile([]Map{got}); err != nil {
					mismatch.Add(1)
					t.Errorf("并发规划表编译失败: %v", err)
					return
				} else if tbl.RootOutside() != want.Outside {
					mismatch.Add(1)
					return
				}
			}
		}()
	}
	wg.Wait()
	if mismatch.Load() != 0 {
		t.Fatalf("并发规划出现 %d 次不一致映射", mismatch.Load())
	}

	// 长度 1 的确定性边界同样成立。
	wantOne := RootMap(1)
	for g := 0; g < 8; g++ {
		var wg2 sync.WaitGroup
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			for i := 0; i < 1000; i++ {
				if RootMap(1) != wantOne {
					t.Errorf("长度 1 规划并发不一致")
					return
				}
			}
		}()
		wg2.Wait()
	}
}

// 基准：结构校验。
func BenchmarkValid(b *testing.B) {
	m := RootMap(65536)
	for i := 0; i < b.N; i++ {
		boolSink = Valid(m)
	}
}

// 基准：单侧重叠几何判定（溢出安全版）。
func BenchmarkOverlaps(b *testing.B) {
	a := Map{Inside: 0, Outside: 100000, Length: 65536}
	c := Map{Inside: 65536, Outside: 165536, Length: 1024}
	for i := 0; i < b.N; i++ {
		boolSink = Overlaps(a, c)
	}
}

// 基准：完整映射表校验（验收口径的“映射检查”热路径）。
func BenchmarkValidateTable(b *testing.B) {
	table := []Map{
		{Inside: 0, Outside: 100000, Length: 65536},
		{Inside: 65536, Outside: 165536, Length: 1024},
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		checkSink = Validate(table)
	}
}

// 基准：长度 1 边界表校验。
func BenchmarkValidateLengthOne(b *testing.B) {
	table := []Map{{Inside: 0, Outside: 100000, Length: 1}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		checkSink = Validate(table)
	}
}

// 基准：不可变表 UID 翻译。
func BenchmarkTableResolve(b *testing.B) {
	tbl := MustCompile([]Map{
		{Inside: 0, Outside: 100000, Length: 65536},
		{Inside: 65536, Outside: 165536, Length: 1024},
	})
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = tbl.Resolve(12345)
	}
}

// 基准：并发启动分配的单步成本（大池避免基准轮次耗尽）。
func BenchmarkAllocatorAllocateRoot(b *testing.B) {
	a, err := NewAllocator(DefaultOutsideBase, 1<<31)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = a.AllocateRoot(1)
	}
}
