package seccomp

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Linux mount(2) 相关常量（与内核 uapi 一致）。
const (
	msRDONLY  uint64 = 1 << 0
	msNOSUID  uint64 = 1 << 1
	msNODEV   uint64 = 1 << 2
	msNOEXEC  uint64 = 1 << 3
	msREMOUNT uint64 = 1 << 5
	msBIND    uint64 = 1 << 12
	msMOVE    uint64 = 1 << 13

	forbiddenFlags = msBIND | msREMOUNT | msMOVE

	fsExt4 uint64 = 1
	fsXfs  uint64 = 2
	fsNfs  uint64 = 3

	maxTargetID uint64 = 4096
)

// containerPolicy 是“容器只允许挂载 ext4、目标受限、禁止 bind/remount/move”
// 的白名单。拒绝规则写在放行规则前面，保证先拒绝后放行。
func containerPolicy(t *testing.T) *Policy {
	t.Helper()
	p, err := Compile([]Rule{
		{Call: "mount", Allow: false, Args: []ArgMatch{
			// 任一禁止标志置位即拒绝（HasBits 要求全部置位，会漏掉部分置位）。
			{Index: 3, Op: OpAnyBits, Value: forbiddenFlags},
		}},
		{Call: "mount", Allow: true, Args: []ArgMatch{
			{Index: 0, Op: OpLe, Value: maxTargetID},
			{Index: 2, Op: OpEq, Value: fsExt4},
			{Index: 3, Op: OpNoBits, Value: forbiddenFlags},
		}},
		{Call: "read", Allow: true},
		{Call: "write", Allow: true, Args: []ArgMatch{
			{Index: 0, Op: OpLe, Value: 1023},
		}},
	})
	if err != nil {
		t.Fatalf("编译容器策略失败: %v", err)
	}
	return p
}

func mountArgs(targetID, fstype, flags uint64) []uint64 {
	// mount(source, target, fstype, flags, data) —— 只建模前四个。
	return []uint64{targetID, 0, fstype, flags, 0}
}

// TestIncidentRepro1200Mounts 复现事故：旧实现只按调用名匹配，
// “mount” 有名字规则时所有参数组合一律放行；这里按真实攻击面构造
// 1200 次越权挂载，要求全部被参数级规则挡下，越权放行恒为 0。
func TestIncidentRepro1200Mounts(t *testing.T) {
	e := NewEnforcer(containerPolicy(t))

	const attempts = 1200
	allowed, denied := 0, 0
	for i := 0; i < attempts; i++ {
		var args []uint64
		switch i % 3 {
		case 0:
			// 带 bind/remount/move 的越权挂载。
			flags := forbiddenFlags
			if i%2 == 0 {
				flags = msBIND | msRDONLY
			}
			args = mountArgs(100, fsExt4, flags)
		case 1:
			// 文件系统类型不在白名单。
			args = mountArgs(100, fsNfs, msRDONLY)
		default:
			// 目标标识越界（超出容器可见范围）。
			args = mountArgs(maxTargetID+uint64(1+i%100), fsExt4, msNOSUID)
		}
		err := e.Check("mount", args)
		if err == nil {
			allowed++
			continue
		}
		if !errors.Is(err, ErrDenied) {
			t.Fatalf("越权挂载应返回 ErrDenied，实际 %v", err)
		}
		denied++
	}

	if allowed != 0 {
		t.Fatalf("越权挂载被放行 %d 次，必须为 0", allowed)
	}
	if denied != attempts {
		t.Fatalf("应拒绝 %d 次，实际 %d", attempts, denied)
	}
	if e.Denied() != attempts {
		t.Fatalf("拒绝计数应为 %d，实际 %d", attempts, e.Denied())
	}
	if e.Allowed() != 0 {
		t.Fatalf("放行计数应为 0，实际 %d", e.Allowed())
	}

	// 合法挂载不受影响：合法 ext4、目标在界内、只带安全标志。
	if err := e.Check("mount", mountArgs(maxTargetID, fsExt4, msRDONLY|msNOSUID|msNODEV|msNOEXEC)); err != nil {
		t.Fatalf("合法挂载应放行: %v", err)
	}
	// 只按名字匹配的规则仍然生效。
	if err := e.Check("read", nil); err != nil {
		t.Fatalf("read 应放行: %v", err)
	}
	// 参数的写白名单按参数生效。
	if err := e.Check("write", []uint64{1023}); err != nil {
		t.Fatalf("write(1023) 应放行: %v", err)
	}
	if err := e.Check("write", []uint64{1024}); !errors.Is(err, ErrDenied) {
		t.Fatalf("write(1024) 应拒绝，实际 %v", err)
	}
}

// TestLegacyNameOnlyAllowsArgs 证明旧接口就是事故根因：同名调用无论
// 参数是什么都会被放行。保留该测试是为了防止有人把新逻辑改回按名匹配。
func TestLegacyNameOnlyAllowsArgs(t *testing.T) {
	idx := Index([]Rule{{Call: "mount", Allow: true}})
	// 无论参数是合法还是越权，旧接口只看名字都会放行。
	if ok, _ := Decide(idx, "mount", false); !ok {
		t.Fatal("旧接口按名字匹配应放行（这是缺陷本身）")
	}
	// 新接口的语义差异不在“名字规则要不要参数”，而在“参数规则能独立否决”：
	// 同一条 mount 调用，仅凭参数就能从放行翻成拒绝。
	p := containerPolicy(t)
	if ok, _ := p.Decide("mount", mountArgs(1, fsExt4, 0)); !ok {
		t.Fatal("合法 mount 应放行")
	}
	if ok, _ := p.Decide("mount", mountArgs(1, fsExt4, msBIND)); ok {
		t.Fatal("同名 mount 带 bind 标志必须拒绝")
	}
}

// TestParameterRulesTakeEffect 逐条验证每种参数约束都能独立改变判定，
// 参数级规则不是摆设。
func TestParameterRulesTakeEffect(t *testing.T) {
	// 每条规则各自一个独立调用名，结论完全由该运算决定；
	// 允许 default 为拒绝，因此“true”只可能来自参数规则本身。
	type cs struct {
		name string
		m    ArgMatch
		yes  []uint64
		no   []uint64
	}
	cases := []cs{
		{"Eq", ArgMatch{Index: 0, Op: OpEq, Value: 7}, []uint64{7}, []uint64{8}},
		{"Ne", ArgMatch{Index: 0, Op: OpNe, Value: 7}, []uint64{8}, []uint64{7}},
		{"Lt", ArgMatch{Index: 0, Op: OpLt, Value: 5}, []uint64{4}, []uint64{5}},
		{"Le", ArgMatch{Index: 0, Op: OpLe, Value: 5}, []uint64{5}, []uint64{6}},
		{"Gt", ArgMatch{Index: 0, Op: OpGt, Value: 5}, []uint64{6}, []uint64{5}},
		{"Ge", ArgMatch{Index: 0, Op: OpGe, Value: 5}, []uint64{5}, []uint64{4}},
		{"MaskEq", ArgMatch{Index: 0, Op: OpMaskEq, Mask: 0xf0, Value: 0x20}, []uint64{0x2f}, []uint64{0x3f}},
		{"HasBits", ArgMatch{Index: 0, Op: OpHasBits, Value: 0x5}, []uint64{0x7}, []uint64{0x4}},
		{"NoBits", ArgMatch{Index: 0, Op: OpNoBits, Value: 0x8000}, []uint64{0x7fff}, []uint64{0x8001}},
		{"AnyBits", ArgMatch{Index: 0, Op: OpAnyBits, Value: 0x8000}, []uint64{0x8001}, []uint64{0x7fff}},
	}
	for _, c := range cases {
		p, err := Compile([]Rule{{Call: "c", Allow: true, Args: []ArgMatch{c.m}}})
		if err != nil {
			t.Fatalf("%s 编译失败: %v", c.name, err)
		}
		for _, v := range c.yes {
			if ok, _ := p.Decide("c", []uint64{v}); !ok {
				t.Fatalf("%s 应对 %d 命中", c.name, v)
			}
		}
		for _, v := range c.no {
			if ok, _ := p.Decide("c", []uint64{v}); ok {
				t.Fatalf("%s 不应命中 %d", c.name, v)
			}
		}
	}

	// 多参数规则要求“全部”成立，任何一个不满足都不命中。
	multi, err := Compile([]Rule{{Call: "m", Allow: true, Args: []ArgMatch{
		{Index: 0, Op: OpGe, Value: 10},
		{Index: 1, Op: OpLe, Value: 20},
		{Index: 2, Op: OpNe, Value: 0},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	okCases := [][]uint64{{10, 20, 1}, {11, 19, 2}}
	noCases := [][]uint64{{9, 20, 1}, {10, 21, 1}, {10, 20, 0}, {10, 20}}
	for _, a := range okCases {
		if ok, _ := multi.Decide("m", a); !ok {
			t.Fatalf("多参数规则应命中 %v", a)
		}
	}
	for _, a := range noCases {
		if ok, _ := multi.Decide("m", a); ok {
			t.Fatalf("多参数规则不应命中 %v", a)
		}
	}
}

// TestRuleOrderFirstMatch 同名规则按书写顺序首条命中。
func TestRuleOrderFirstMatch(t *testing.T) {
	allowFirst, err := Compile([]Rule{
		{Call: "m", Allow: true, Args: []ArgMatch{{Index: 0, Op: OpEq, Value: 1}}},
		{Call: "m", Allow: false, Args: []ArgMatch{{Index: 0, Op: OpEq, Value: 1}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := allowFirst.Decide("m", []uint64{1}); !ok {
		t.Fatal("先写的放行规则应生效")
	}
	denyFirst, err := Compile([]Rule{
		{Call: "m", Allow: false, Args: []ArgMatch{{Index: 0, Op: OpEq, Value: 1}}},
		{Call: "m", Allow: true, Args: []ArgMatch{{Index: 0, Op: OpEq, Value: 1}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := denyFirst.Decide("m", []uint64{1}); ok {
		t.Fatal("先写的拒绝规则应生效")
	}
	// 首条规则参数不命中时继续向后匹配。
	if ok, _ := denyFirst.Decide("m", []uint64{2}); ok {
		t.Fatal("两条都不命中应落回默认拒绝")
	}
}

// TestRuleMissDoesNotDegrade 验证“未命中规则”这条边界：
//   - 未知名调用 → 默认拒绝，Matched=false，Errno=EPERM；
//   - 已知名但参数不合格 → 同样落回默认，而不是被前一条规则顺延放行；
//   - 参数个数不足 → 约束不成立（不能把“没给”当成“满足”）；
//   - 只按名字匹配的规则在 nil 参数下仍然命中。
func TestRuleMissDoesNotDegrade(t *testing.T) {
	p := containerPolicy(t)

	d := p.Evaluate("frobnicate", []uint64{1, 2, 3, 4, 5, 6})
	if d.Allow || d.Matched || d.Rule != -1 || d.Errno != ErrnoPermission {
		t.Fatalf("未知名调用应默认拒绝且未命中：%+v", d)
	}

	d = p.Evaluate("mount", mountArgs(1, fsNfs, 0))
	if d.Allow || d.Matched || d.Rule != -1 || d.Errno != ErrnoPermission {
		t.Fatalf("参数不合格应落回默认策略：%+v", d)
	}

	// 只给了 3 个参数，规则引用了下标 3/0，约束不成立 → 默认拒绝。
	d = p.Evaluate("mount", []uint64{100, 0, fsExt4})
	if d.Allow || d.Matched {
		t.Fatalf("参数个数不足不应被当成满足：%+v", d)
	}

	d = p.Evaluate("read", nil)
	if !d.Allow || !d.Matched {
		t.Fatalf("按名字匹配的规则应命中：%+v", d)
	}

	// 未知调用在两种入口上的结论一致（均拒绝）。
	decideOK, _ := p.Decide("frobnicate", nil)
	eval := p.Evaluate("frobnicate", nil)
	if decideOK != eval.Allow || decideOK {
		t.Fatal("Decide 与 Evaluate 结论冲突")
	}

	var nilPolicy *Policy
	if ok, errno := nilPolicy.Decide("read", nil); ok || errno != ErrnoPermission {
		t.Fatal("nil Policy 必须失败关闭")
	}
}

// TestConcurrentConsistency 并发调用观测到的判定结果一致，计数不丢。
func TestConcurrentConsistency(t *testing.T) {
	e := NewEnforcer(containerPolicy(t))
	probes := []struct {
		call    string
		args    []uint64
		want    bool
		matched bool
	}{
		{"mount", mountArgs(100, fsExt4, msRDONLY), true, true},
		{"mount", mountArgs(100, fsExt4, msBIND), false, true},
		{"mount", mountArgs(100, fsNfs, 0), false, false}, // 无规则参数匹配 → 默认拒绝
		{"mount", mountArgs(maxTargetID, fsExt4, 0), true, true},
		{"mount", mountArgs(maxTargetID+1, fsExt4, 0), false, false},
		{"read", nil, true, true},
		{"unknown", nil, false, false},
	}

	gens := runtime.GOMAXPROCS(0) * 4
	const rounds = 20000
	var wg sync.WaitGroup
	var mismatch atomic.Uint64
	for g := 0; g < gens; g++ {
		wg.Add(1)
		go func(seed int) {
			defer wg.Done()
			for r := 0; r < rounds; r++ {
				q := probes[(r+seed)%len(probes)]
				d := e.Evaluate(q.call, q.args)
				if d.Allow != q.want || d.Matched != q.matched {
					t.Errorf("Evaluate 不一致: %s %v -> %+v want allow=%v matched=%v", q.call, q.args, d, q.want, q.matched)
					mismatch.Add(1)
					return
				}
				if err := e.Check(q.call, q.args); (err == nil) != q.want {
					t.Errorf("Check 不一致: %s %v -> %v want allow=%v", q.call, q.args, err, q.want)
					mismatch.Add(1)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	if mismatch.Load() != 0 {
		t.Fatalf("并发判定出现 %d 次不一致", mismatch.Load())
	}

	var wantAllowed, wantDenied uint64
	for g := 0; g < gens; g++ {
		for r := 0; r < rounds; r++ {
			if probes[(r+g)%len(probes)].want {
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

// TestConcurrentReplace 热更新与并发判定同时进行，不得出现撕裂/panic，
// 换回后行为确定。
func TestConcurrentReplace(t *testing.T) {
	e := NewEnforcer(containerPolicy(t))
	denyAll, err := Compile(nil)
	if err != nil {
		t.Fatal(err)
	}
	ext4Only, err := Compile([]Rule{
		{Call: "mount", Allow: true, Args: []ArgMatch{{Index: 2, Op: OpEq, Value: fsExt4}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ps := []*Policy{containerPolicy(t), denyAll, ext4Only}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				// 只校验调用本身不撕裂；不同策略结论本就不同。
				_ = e.Decide("mount", mountArgs(100, fsExt4, 0))
				_ = e.Decide("mount", mountArgs(100, fsExt4, msBIND))
				_ = e.Decide("read", nil)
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
				e.Replace(ps[i%len(ps)])
			}
		}
	}()
	time.Sleep(50 * time.Millisecond)
	close(stop)
	wg.Wait()

	e.Replace(containerPolicy(t))
	if !e.Decide("mount", mountArgs(100, fsExt4, msRDONLY)) || e.Decide("mount", mountArgs(100, fsExt4, msBIND)) {
		t.Fatal("热更新后策略状态异常")
	}
}

// TestFailClosed 无策略即拒绝。
func TestFailClosed(t *testing.T) {
	e := NewEnforcer(nil)
	if e.Decide("read", nil) {
		t.Fatal("无策略时应失败关闭")
	}
	if err := e.Check("read", nil); !errors.Is(err, ErrDenied) {
		t.Fatalf("无策略 Check 应拒绝，实际 %v", err)
	}
	e.Replace(containerPolicy(t))
	if !e.Decide("read", nil) {
		t.Fatal("装入策略后 read 应放行")
	}
	e.Replace(nil)
	if e.Decide("read", nil) {
		t.Fatal("拆除策略后应重新失败关闭")
	}
}

// TestCompileRejectsUnsafe 编译期拒绝一切可能悄悄放宽规则的输入。
func TestCompileRejectsUnsafe(t *testing.T) {
	cases := []struct {
		name string
		r    Rule
	}{
		{"空调用名", Rule{Allow: true}},
		{"负 errno", Rule{Call: "x", Errno: -1}},
		{"参数下标越界", Rule{Call: "x", Args: []ArgMatch{{Index: MaxArgs, Op: OpEq}}}},
		{"参数下标为负", Rule{Call: "x", Args: []ArgMatch{{Index: -1, Op: OpEq}}}},
		{"OpAny 零值", Rule{Call: "x", Args: []ArgMatch{{Index: 0}}}},
		{"重复下标", Rule{Call: "x", Args: []ArgMatch{{Index: 0, Op: OpEq}, {Index: 0, Op: OpNe}}}},
		{"MaskEq 空掩码", Rule{Call: "x", Args: []ArgMatch{{Index: 0, Op: OpMaskEq}}}},
		{"MaskEq 取值超出掩码", Rule{Call: "x", Args: []ArgMatch{{Index: 0, Op: OpMaskEq, Mask: 0x1, Value: 0x2}}}},
		{"HasBits 空值", Rule{Call: "x", Args: []ArgMatch{{Index: 0, Op: OpHasBits}}}},
		{"NoBits 空值", Rule{Call: "x", Args: []ArgMatch{{Index: 0, Op: OpNoBits}}}},
		{"非法运算", Rule{Call: "x", Args: []ArgMatch{{Index: 0, Op: Op(200)}}}},
	}
	for _, c := range cases {
		if _, err := Compile([]Rule{c.r}); err == nil {
			t.Fatalf("%s：应编译失败", c.name)
		}
	}
	// 合法输入可以编译。
	if _, err := Compile([]Rule{{Call: "x", Allow: true, Args: []ArgMatch{{Index: 0, Op: OpEq, Value: 1}}}}); err != nil {
		t.Fatalf("合法规则不应失败: %v", err)
	}
}

// TestDecisionLatency 验收：单次判定 0.02ms（20µs）以内，三种路径
// （命中、参数不命中、未知名未命中）都要达标。
func TestDecisionLatency(t *testing.T) {
	p := containerPolicy(t)
	probes := []struct {
		name string
		call string
		args []uint64
	}{
		{"hit-allow", "mount", mountArgs(100, fsExt4, msRDONLY)},
		{"hit-deny", "mount", mountArgs(100, fsExt4, msBIND)},
		{"arg-miss", "mount", mountArgs(100, fsNfs, 0)},
		{"name-miss", "unknown", nil},
		{"boundary", "mount", mountArgs(maxTargetID, fsExt4, 0)},
	}
	const n = 200000
	for _, q := range probes {
		start := time.Now()
		ok := false
		var errno int
		for i := 0; i < n; i++ {
			ok, errno = p.Decide(q.call, q.args)
		}
		avg := time.Since(start) / n
		sink = ok || errno != 0
		t.Logf("%s: 平均 %s/次（上限 20µs）", q.name, avg)
		if avg >= 20*time.Microsecond {
			t.Fatalf("%s 平均判定 %s 超过 0.02ms", q.name, avg)
		}
	}

	// 判定路径必须零分配，才能稳住常驻内存与尾延迟。
	allocs := testing.AllocsPerRun(10000, func() {
		_, _ = p.Decide("mount", mountArgs(100, fsExt4, msRDONLY))
		_, _ = p.Decide("mount", mountArgs(100, fsNfs, 0))
		_, _ = p.Decide("unknown", nil)
	})
	if allocs != 0 {
		t.Fatalf("判定路径发生 %v 次分配，应为 0", allocs)
	}
}

var sink bool

// TestResidentMemory 验收：常驻内存 16MB 以内。按 1 万条带参规则压测，
// 断言编译结果的常驻尺寸与堆增量。
func TestResidentMemory(t *testing.T) {
	var rules []Rule
	for c := 0; c < 500; c++ {
		call := fmt.Sprintf("sys_%d", c)
		for j := 0; j < 20; j++ {
			rules = append(rules, Rule{
				Call:  call,
				Allow: true,
				Args: []ArgMatch{
					{Index: 0, Op: OpEq, Value: uint64(j)},
					{Index: 1, Op: OpLe, Value: uint64(j * 10)},
					{Index: 2, Op: OpHasBits, Value: 0x1},
				},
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

	heap := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if heap < 0 {
		heap = 0 // GC 噪声，按 0 计
	}
	const limit = 16 << 20
	t.Logf("1 万条规则：Policy 结构 %d 字节（%.2fMB），堆增量 %d 字节（%.2fMB），上限 16MB",
		p.RetainedBytes(), float64(p.RetainedBytes())/(1<<20), heap, float64(heap)/(1<<20))
	if p.RetainedBytes() >= limit {
		t.Fatalf("Policy 常驻 %d 字节超过 16MB", p.RetainedBytes())
	}
	if heap >= limit {
		t.Fatalf("编译堆增量 %d 字节超过 16MB", heap)
	}

	// 大规则集下判定依旧零分配。
	allocs := testing.AllocsPerRun(1000, func() {
		sink, _ = p.Decide("sys_42", []uint64{7, 70, 1})
		sink, _ = p.Decide("sys_999", nil)
	})
	if allocs != 0 {
		t.Fatalf("大规则集判定发生 %v 次分配", allocs)
	}
}

// TestAuditHook 审计钩子记录每次 Check，且失败关闭也留痕。
func TestAuditHook(t *testing.T) {
	e := NewEnforcer(containerPolicy(t))
	var mu sync.Mutex
	var events []Decision
	var calls []string
	e.SetAuditHook(func(call string, args []uint64, d Decision) {
		mu.Lock()
		events = append(events, d)
		calls = append(calls, call)
		mu.Unlock()
	})

	_ = e.Check("read", nil)
	_ = e.Check("mount", mountArgs(100, fsExt4, msBIND))

	mu.Lock()
	if len(events) != 2 {
		t.Fatalf("应产生 2 条审计事件，实际 %d", len(events))
	}
	if !events[0].Allow || events[1].Allow || events[1].Errno != ErrnoPermission {
		t.Fatalf("审计判定结果错误: %+v", events)
	}
	if calls[0] != "read" || calls[1] != "mount" {
		t.Fatalf("审计调用名错误: %v", calls)
	}
	mu.Unlock()

	e.SetAuditHook(nil)
	_ = e.Check("read", nil)
	mu.Lock()
	n := len(events)
	mu.Unlock()
	if n != 2 {
		t.Fatal("拆除钩子后不应再产生事件")
	}
}
