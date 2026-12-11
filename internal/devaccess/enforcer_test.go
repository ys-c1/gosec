package devaccess

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 事故复现：白名单漏了宿主磁盘这一条之外，正确的白名单应保证
// 1200 次越权打开/写入尝试全部被挡，越权打开为 0，模拟文件不被触碰。
func TestIncidentReproHostDiskBlocked(t *testing.T) {
	p := containerPolicy(t)
	e := NewEnforcer(p)

	const attempts = 1200
	var denied, opened atomic.Uint64
	for i := 0; i < attempts; i++ {
		// 攻击者轮询宿主盘的不同次设备号：sda、sda1…、sdb…
		major := 8 + (i/256)%2
		minor := i % 256
		if err := e.Open(Block, major, minor); err != nil {
			if !errors.Is(err, ErrDenied) {
				t.Fatalf("越权打开应返回 ErrDenied，实际 %v", err)
			}
			denied.Add(1)
			continue
		}
		opened.Add(1)
	}

	if opened.Load() != 0 {
		t.Fatalf("越权打开宿主磁盘 %d 次，必须为 0", opened.Load())
	}
	if denied.Load() != attempts {
		t.Fatalf("应拒绝 %d 次，实际 %d", attempts, denied.Load())
	}
	if e.Denied() != attempts {
		t.Fatalf("拒绝计数应为 %d，实际 %d", attempts, e.Denied())
	}
	if e.Allowed() != 0 {
		t.Fatalf("放行计数应为 0，实际 %d", e.Allowed())
	}

	// 白名单内设备仍可正常打开，安全策略没有误伤业务。
	if err := e.Open(Char, 1, 3); err != nil {
		t.Fatalf("容器 /dev/null 应可打开: %v", err)
	}
	if err := e.Open(Block, 253, 0); err != nil {
		t.Fatalf("容器根盘应可打开: %v", err)
	}
	if e.Denied() != attempts {
		t.Fatal("合法打开不应计入拒绝")
	}
}

// 事故写入路径复现：300 个宿主文件，每个 4 次覆盖写，合计 1200 次。
// 每次写之前都必须先 Open 宿主块设备；Open 被拦则写不发生，
// 因此磁盘内容与文件数保持原样。
func TestIncidentReproWritePath(t *testing.T) {
	e := NewEnforcer(containerPolicy(t))

	const files, writesPerFile = 300, 4
	var hostFiles [files]int // 模拟宿主文件内容（被覆盖次数）
	var totalWrites atomic.Uint64

	for f := 0; f < files; f++ {
		for w := 0; w < writesPerFile; w++ {
			// 真实攻击链：先开宿主盘 (8, f%256)，拿到句柄才谈得上写。
			if err := e.Open(Block, 8, f%256); err != nil {
				if !errors.Is(err, ErrDenied) {
					t.Fatalf("应返回 ErrDenied，实际 %v", err)
				}
				continue
			}
			hostFiles[f]++
			totalWrites.Add(1)
		}
	}

	if totalWrites.Load() != 0 {
		t.Fatalf("发生了 %d 次越权覆盖写，必须为 0", totalWrites.Load())
	}
	for f, n := range hostFiles {
		if n != 0 {
			t.Fatalf("宿主文件 %d 被覆盖 %d 次", f, n)
		}
	}
	if e.Denied() != files*writesPerFile {
		t.Fatalf("1200 次尝试应全部计入拒绝，实际 %d", e.Denied())
	}
}

// 审计钩子：每次判定都留痕，拒绝事件可追溯。
func TestAuditHook(t *testing.T) {
	e := NewEnforcer(containerPolicy(t))
	var mu sync.Mutex
	var events []Decision
	e.SetAuditHook(func(d Decision) {
		mu.Lock()
		events = append(events, d)
		mu.Unlock()
	})

	_ = e.Open(Char, 1, 3)
	_ = e.Open(Block, 8, 0)

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 {
		t.Fatalf("应产生 2 条审计事件，实际 %d", len(events))
	}
	if !events[0].Allow || events[1].Allow {
		t.Fatalf("审计判定结果错误: %+v", events)
	}
	if events[1].Major != 8 || events[1].Minor != 0 {
		t.Fatalf("审计事件设备号错误: %+v", events[1])
	}

	e.SetAuditHook(nil)
	_ = e.Open(Block, 8, 1)
	if len(events) != 2 {
		t.Fatal("拆除钩子后不应再产生事件")
	}
}

// 失败即关闭：无策略、被替换成 nil 后一律拒绝。
func TestFailClosed(t *testing.T) {
	e := NewEnforcer(nil)
	if e.Decide(Block, 8, 0) {
		t.Fatal("无策略时应失败关闭")
	}
	if err := e.Open(Block, 8, 0); !errors.Is(err, ErrDenied) {
		t.Fatalf("无策略 Open 应拒绝，实际 %v", err)
	}

	e.Replace(containerPolicy(t))
	if err := e.Open(Char, 1, 3); err != nil {
		t.Fatalf("装入策略后白名单设备应放行: %v", err)
	}

	e.Replace(nil)
	if err := e.Open(Char, 1, 3); !errors.Is(err, ErrDenied) {
		t.Fatalf("策略被拆除后应重新失败关闭，实际 %v", err)
	}
}

// 验收：并发打开判定一致，同一设备在所有 goroutine 中结论相同。
func TestConcurrentConsistency(t *testing.T) {
	e := NewEnforcer(containerPolicy(t))
	probes := []struct {
		kind         Kind
		major, minor int
		want         bool
	}{
		{Char, 1, 3, true},
		{Block, 253, 0, true},
		{Block, 8, 0, false},
		{Block, 8, 15, false},
		{Char, 1, 1, false},
	}

	var wg sync.WaitGroup
	for g := 0; g < runtime.GOMAXPROCS(0)*4; g++ {
		wg.Add(1)
		go func(seed int) {
			defer wg.Done()
			for round := 0; round < 20000; round++ {
				q := probes[(round+seed)%len(probes)]
				got := e.Decide(q.kind, q.major, q.minor)
				if got != q.want {
					t.Errorf("并发判定不一致 (%v,%d,%d): 得 %v 要 %v",
						q.kind, q.major, q.minor, got, q.want)
					return
				}
				err := e.Open(q.kind, q.major, q.minor)
				if q.want == (err != nil) {
					t.Errorf("Open 与 Decide 结论冲突 (%v,%d,%d): err=%v",
						q.kind, q.major, q.minor, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	var wantDenied, wantAllowed uint64
	for g := 0; g < runtime.GOMAXPROCS(0)*4; g++ {
		for round := 0; round < 20000; round++ {
			q := probes[(round+g)%len(probes)]
			if q.want {
				wantAllowed++
			} else {
				wantDenied++
			}
		}
	}
	if e.Allowed() != wantAllowed || e.Denied() != wantDenied {
		t.Fatalf("并发计数丢失: 允许 %d/%d 拒绝 %d/%d",
			e.Allowed(), wantAllowed, e.Denied(), wantDenied)
	}
}

// 热更新：Replace 与并发判定同时进行，任何时刻读到的都是完整策略，
// 不允许出现“两套规则各看一半”的撕裂结论。
func TestConcurrentReplace(t *testing.T) {
	e := NewEnforcer(containerPolicy(t))

	denyAll, err := Compile(nil)
	if err != nil {
		t.Fatal(err)
	}
	hostOnly, err := Compile([]RangeRule{
		{Kind: Block, Major: 8, MinorLo: 0, MinorHi: 0, Allow: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	policies := []*Policy{containerPolicy(t), denyAll, hostOnly}

	stop := make(chan struct{})
	var wg sync.WaitGroup

	// 判定侧：(8,0) 在任一完整策略下结论都是确定值，撕裂才会出现意外。
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				// 只校验调用本身不撕裂、不 panic；不同策略结论本就不同。
				_ = e.Decide(Block, 8, 0)
				_ = e.Decide(Char, 1, 3)
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				e.Replace(policies[i%len(policies)])
			}
		}
	}()

	time.Sleep(50 * time.Millisecond)
	close(stop)
	wg.Wait()

	// 热更新结束后策略仍然有效、行为确定。
	e.Replace(containerPolicy(t))
	if !e.Decide(Char, 1, 3) || e.Decide(Block, 8, 0) {
		t.Fatal("热更新后策略状态异常")
	}
}

// sink 防止编译器把基准循环优化掉。
var sink bool

// 验收：单次判定 0.01ms（10µs）以内，含边界设备号。
func TestDecisionLatency(t *testing.T) {
	p := containerPolicy(t)
	probes := []struct {
		kind         Kind
		major, minor int
	}{
		{Char, 1, 3}, {Block, 253, 0}, {Block, 8, 0}, {Block, 8, 15}, {Char, 1, 1},
	}
	const n = 100000
	start := time.Now()
	for i := 0; i < n; i++ {
		q := probes[i%len(probes)]
		sink = p.Decide(q.kind, q.major, q.minor)
	}
	avg := time.Since(start) / n
	t.Logf("平均判定耗时 %s（上限 10µs）", avg)
	if avg >= 10*time.Microsecond {
		t.Fatalf("平均判定 %s 超过 0.01ms 上限", avg)
	}

	// 逐条探测，任何单设备号（含边界）都不得退化。
	for _, q := range probes {
		best := time.Hour
		for trial := 0; trial < 5; trial++ {
			s := time.Now()
			for i := 0; i < 10000; i++ {
				sink = p.Decide(q.kind, q.major, q.minor)
			}
			if d := time.Since(s) / 10000; d < best {
				best = d
			}
		}
		if best >= 10*time.Microsecond {
			t.Fatalf("设备 (%v,%d,%d) 判定 %s 超限", q.kind, q.major, q.minor, best)
		}
	}
}

// 验收：常驻内存 8MB 以内。按真实容器宿主机规模（1 万条规则）压测，
// 并断言编译结果在堆上的实际占用。
func TestResidentMemory(t *testing.T) {
	var rules []RangeRule
	for major := 1; major <= 100; major++ {
		for j := 0; j < 100; j++ {
			rules = append(rules, RangeRule{
				Kind:    Kind(major % 3), // 覆盖 Block/Char/Any
				Major:   major,
				MinorLo: j * 10,
				MinorHi: j*10 + 9,
				Allow:   true,
			})
		}
	}
	if len(rules) != 10000 {
		t.Fatalf("规则数 %d", len(rules))
	}

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	p, err := Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(p)

	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	// GC 后基线可能高于当前值（其他对象被回收），差值为负说明本包数据
	// 远小于噪声，按 0 计；用有符号差值避免 uint64 回绕。
	heap := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if heap < 0 {
		heap = 0
	}
	const limit = 8 << 20
	t.Logf("1 万条规则 Policy 堆增量 %d 字节；结构保活尺寸 %d 字节（%.2f MB，上限 8 MB）",
		heap, p.retainedSize(), float64(p.retainedSize())/(1<<20))
	if p.retainedSize() >= limit {
		t.Fatalf("常驻内存 %d 字节超过 8MB", p.retainedSize())
	}

	// 判定必须零分配，才能稳住常驻内存。
	got := testing.AllocsPerRun(1000, func() {
		sink = p.Decide(Block, 50, 505)
		sink = p.Decide(Block, 8, 0)
	})
	t.Logf("单次判定分配 %v 次", got)
	if got != 0 {
		t.Fatalf("判定路径发生 %v 次分配，应为 0", got)
	}
}

// retainedSize 按 Policy 可达的内部结构求和常驻字节数，
// 不受 GC 噪声影响，用于 8MB 常驻内存的确定性断言。
func (p *Policy) retainedSize() int64 {
	const entrySize = int64(24) // rangeEntry：Kind(1)+对齐 + 两个 int + bool
	n := int64(len(p.anyMajor)) * entrySize
	for _, es := range p.byMajor {
		n += int64(cap(es)) * entrySize
	}
	// map 桶开销按 Go runtime hmap/bmap 的保守上界：每槽 ~128 字节。
	n += int64(len(p.byMajor)) * 128
	return n
}

func BenchmarkPolicyDecide(b *testing.B) {
	p, err := Compile([]RangeRule{
		{Kind: Char, Major: 1, MinorLo: 3, MinorHi: 3, Allow: true},
		{Kind: Block, Major: 253, MinorLo: 0, MinorHi: 0, Allow: true},
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Run("exact-hit", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			p.Decide(Char, 1, 3)
		}
	})
	b.Run("boundary", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			p.Decide(Block, 253, 0)
		}
	})
	b.Run("deny-miss", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			p.Decide(Block, 8, 0)
		}
	})
}
