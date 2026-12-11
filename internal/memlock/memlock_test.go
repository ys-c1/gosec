package memlock

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMemlock(t *testing.T) {
	if !Unsafe(Region{Bytes: 100, Swapped: true}) {
		t.Fatal("已换出未锁定应判不安全")
	}
	if Unsafe(Region{Bytes: 100, Locked: true, Swapped: true}) {
		t.Fatal("已锁定不应判不安全")
	}
	if !Lockable(100, 200, 50) {
		t.Fatal("额度够应可锁")
	}
	if Lockable(180, 200, 50) {
		t.Fatal("额度不够不应可锁")
	}
}

func TestLockableBoundary(t *testing.T) {
	cases := []struct {
		used, limit, need int
		want              bool
	}{
		{0, 100, 100, true},              // 恰好用尽
		{0, 100, 101, false},             // 差一字节
		{99, 100, 1, true},               // 剩一字节
		{99, 100, 2, false},              // 差一字节
		{0, 0, 1, false},                 // 无额度
		{0, 100, 0, false},               // 零需求
		{-1, 100, 1, false},              // 非法已用
		{101, 100, 1, false},             // 已用超限
		{1 << 62, maxInt, 1 << 60, true}, // 不因相加溢出而误判
		{maxInt - 1, maxInt, 1, true},    // 大数值边界不溢出
		{maxInt, maxInt, 1, false},       // 已用满
	}
	for _, c := range cases {
		if got := Lockable(c.used, c.limit, c.need); got != c.want {
			t.Errorf("Lockable(%d,%d,%d)=%v want %v", c.used, c.limit, c.need, got, c.want)
		}
	}
}

func TestPoolBudgetBoundary(t *testing.T) {
	ps := pageSize()
	p := NewPool(3 * ps)

	a, err := p.Lock(ps)
	if err != nil {
		t.Fatalf("首个分配应成功：%v", err)
	}
	b, err := p.Lock(ps)
	if err != nil {
		t.Fatalf("第二个分配应成功：%v", err)
	}
	// 剩余 1 页；请求 1 字节也要按整页算，所以应当失败且不污染额度。
	if _, err := p.Lock(ps + 1); !errors.Is(err, ErrLimit) {
		t.Fatalf("超出额度应返回 ErrLimit：%v", err)
	}
	if got := p.Stats().Used; got != 2*ps {
		t.Fatalf("失败分配不应改变已用额度：%d", got)
	}
	// 边界上恰好用尽。
	c, err := p.Lock(ps)
	if err != nil {
		t.Fatalf("额度边界应可分配：%v", err)
	}
	if _, err := p.Lock(1); !errors.Is(err, ErrLimit) {
		t.Fatalf("额度用尽应返回 ErrLimit：%v", err)
	}
	// 关闭后额度立即回收，且不要求 LIFO。
	if err := b.Close(); err != nil {
		t.Fatalf("关闭失败：%v", err)
	}
	if st := p.Stats(); st.Used != 2*ps {
		t.Fatalf("关闭后已用应回落：%+v", st)
	}
	d, err := p.Lock(ps)
	if err != nil {
		t.Fatalf("回收后应可再分配：%v", err)
	}
	for _, x := range []*Buffer{a, c, d} {
		if err := x.Close(); err != nil {
			t.Fatalf("关闭失败：%v", err)
		}
	}
	if err := d.Close(); err != nil {
		t.Fatalf("重复 Close 应无害：%v", err)
	}
	if st := p.Stats(); st.Used != 0 || st.Regions != 0 {
		t.Fatalf("全部关闭后已用与区域数应归零：%+v", st)
	}
	// 关闭的区域可能被保留为已锁定空闲区域，Drop 后必须彻底归还。
	p.Drop()
	if st := p.Stats(); st.Locked() != 0 {
		t.Fatalf("Drop 后不应再锁定任何字节：%+v", st)
	}
}

// TestSpareReuseStaysLocked 验证热路径复用的是“仍锁定”的区域：复用
// 过程中 VmLck 不下降，也不产生新的锁定调用。
func TestSpareReuseStaysLocked(t *testing.T) {
	if testing.Short() {
		t.Skip("需要读取 /proc")
	}
	ps := pageSize()
	p := NewPool(4 * ps)
	if err := p.Prewarm(ps, 4); err != nil {
		t.Skipf("环境不允许锁定：%v", err)
	}
	st := p.Stats()
	if st.Locked() != 4*ps || st.Regions != 0 {
		t.Fatalf("预热后应保留 4 页锁定空闲区域：%+v", st)
	}
	vmlck, err := statusKB("VmLck")
	if err != nil {
		t.Skipf("无法读取 VmLck：%v", err)
	}
	if vmlck < 4*ps/1024 {
		t.Fatalf("预热区域未反映在 VmLck 中：%d kB", vmlck)
	}
	var bufs []*Buffer
	for i := 0; i < 4; i++ {
		b, err := p.Lock(ps)
		if err != nil {
			t.Fatalf("复用失败：%v", err)
		}
		bufs = append(bufs, b)
	}
	if st := p.Stats(); st.Spare != 0 || st.Used != 4*ps {
		t.Fatalf("复用后额度与保留数不对：%+v", st)
	}
	if after, err := statusKB("VmLck"); err == nil && after != vmlck {
		t.Fatalf("复用热路径改变了 VmLck：%d -> %d kB", vmlck, after)
	}
	for _, b := range bufs {
		if err := b.Close(); err != nil {
			t.Fatalf("关闭失败：%v", err)
		}
	}
	if st := p.Stats(); st.Spare != 4*ps {
		t.Fatalf("关闭后应回到保留状态：%+v", st)
	}
	p.Drop()
	if after, err := statusKB("VmLck"); err == nil && after >= vmlck {
		t.Fatalf("Drop 后 VmLck 未回落：%d -> %d kB", vmlck, after)
	}
}

func TestPoolInvalid(t *testing.T) {
	p := NewPool(1 << 20)
	for _, n := range []int{0, -1, maxRegionSize() + 1} {
		if _, err := p.Lock(n); !errors.Is(err, ErrSize) {
			t.Errorf("Lock(%d) 应返回 ErrSize：%v", n, err)
		}
	}
	if _, err := NewPool(0).Lock(1); !errors.Is(err, ErrLimit) {
		t.Fatalf("零额度池应拒绝：%v", err)
	}
	var nilPool *Pool
	if _, err := nilPool.Lock(1); err == nil {
		t.Fatal("nil 池不应成功")
	}
}

func TestBufferLockedAndWipe(t *testing.T) {
	p := NewPool(1 << 20)
	b, err := p.Lock(4096)
	if err != nil {
		t.Fatalf("分配失败：%v", err)
	}
	defer b.Close()
	if !b.Locked() {
		t.Fatal("新分配的区域应处于锁定状态")
	}
	for i := range b.Bytes() {
		b.Bytes()[i] = 0xAA
	}
	b.Wipe()
	for i, v := range b.Bytes() {
		if v != 0 {
			t.Fatalf("Wipe 后第 %d 字节未清零：%x", i, v)
		}
	}
	if b.Bytes()[0] = 1; !b.Locked() {
		t.Fatal("Wipe 不应解锁")
	}
	if err := b.Close(); err != nil {
		t.Fatalf("关闭失败：%v", err)
	}
	if b.Locked() || b.Bytes() != nil {
		t.Fatal("关闭后不应再暴露存储")
	}
	if _, err := b.Region(); !errors.Is(err, ErrClosedBuffer) {
		t.Fatalf("关闭后 Region 应报错：%v", err)
	}
}

// TestLockedNotSwapped 直接向内核核对：锁定区域在 VmLck 中计数，
// 且 pagemap 中没有换出页。这是验收里“被换出为 0”的最小证明。
func TestLockedNotSwapped(t *testing.T) {
	if testing.Short() {
		t.Skip("需要读取 /proc")
	}
	p := NewPool(8 << 20)
	b, err := p.Lock(1 << 20)
	if err != nil {
		t.Skipf("环境不允许锁定：%v", err)
	}
	defer b.Close()
	buf := b.Bytes()
	for i := 0; i < len(buf); i += pageSize() {
		buf[i] = 1
	}
	vmlck, err := statusKB("VmLck")
	if err != nil {
		t.Skipf("无法读取 VmLck：%v", err)
	}
	if vmlck < 1024 {
		t.Fatalf("VmLck 未反映锁定：%d kB", vmlck)
	}
	r, err := b.Region()
	if err != nil {
		t.Skipf("无法读取 pagemap：%v", err)
	}
	if r.Swapped || Unsafe(r) {
		t.Fatalf("锁定区域不应被换出：%+v", r)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("关闭失败：%v", err)
	}
	p.Drop()
	if after, err := statusKB("VmLck"); err == nil && after >= vmlck {
		t.Fatalf("Drop 后 VmLck 未回落：%d -> %d kB", vmlck, after)
	}
}

func TestLockLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("短模式不测时延")
	}
	p := NewPool(16 << 20)
	const size = 64 << 10
	var worst time.Duration
	for i := 0; i < 100; i++ {
		start := time.Now()
		b, err := p.Lock(size)
		d := time.Since(start)
		if err != nil {
			t.Fatalf("分配失败：%v", err)
		}
		if d > worst {
			worst = d
		}
		b.Close()
	}
	if worst > 500*time.Microsecond {
		t.Fatalf("单次锁定耗时 %v 超出 0.5ms 验收线", worst)
	}
	t.Logf("最坏锁定耗时 %v", worst)
}

func TestConcurrentAllocConsistent(t *testing.T) {
	ps := pageSize()
	const workers = 16
	p := NewPool(workers * ps)

	// 并发抢占同一额度：成功数必须正好等于额度页数，不能超卖；
	// 失败者不能改变额度，也不能让已持有者失效。
	var wg sync.WaitGroup
	var mu sync.Mutex
	var held []*Buffer
	failed := 0
	start := make(chan struct{})
	for i := 0; i < workers*2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			b, err := p.Lock(ps)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if !errors.Is(err, ErrLimit) {
					t.Errorf("意外错误：%v", err)
				}
				failed++
				return
			}
			held = append(held, b)
		}()
	}
	close(start)
	wg.Wait()
	if len(held) != workers || failed != workers {
		t.Fatalf("额度应恰好满足 %d 个成功：成功 %d 失败 %d", workers, len(held), failed)
	}
	if st := p.Stats(); st.Used != workers*ps || st.Regions != workers {
		t.Fatalf("统计不一致：%+v", st)
	}

	// 并发观测：每个快照内部必须自洽，所有区域均为锁定。
	var owg sync.WaitGroup
	for i := 0; i < 8; i++ {
		owg.Add(1)
		go func() {
			defer owg.Done()
			for j := 0; j < 200; j++ {
				s := p.Snapshot()
				sum := 0
				for _, r := range s.Regions {
					if !r.Locked {
						t.Errorf("观测到未锁定区域：%+v", r)
					}
					sum += r.Bytes
				}
				if len(s.Regions) != s.Stats.Regions || sum != s.Stats.Used {
					t.Errorf("快照不自洽：sum=%d stats=%+v", sum, s.Stats)
				}
			}
		}()
	}
	owg.Wait()

	for _, b := range held {
		if err := b.Close(); err != nil {
			t.Fatalf("关闭失败：%v", err)
		}
	}
	if st := p.Stats(); st.Used != 0 || st.Regions != 0 {
		t.Fatalf("清理后应归零：%+v", st)
	}
}

func TestDefaultPool(t *testing.T) {
	if l := DefaultPool().Limit(); l <= 0 || l > defaultCap {
		t.Fatalf("默认额度异常：%d", l)
	}
	b, err := Lock(4096)
	if err != nil {
		t.Skipf("默认池无法分配：%v", err)
	}
	if st := DefaultStats(); st.Used < 4096 {
		t.Fatalf("默认统计未生效：%+v", st)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("关闭失败：%v", err)
	}
}

func statusKB(key string) (int, error) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, key+":") {
			continue
		}
		fields := strings.Fields(line[len(key)+1:])
		if len(fields) == 0 {
			return 0, fmt.Errorf("%s: 空值", key)
		}
		var n int
		if _, err := fmt.Sscanf(fields[0], "%d", &n); err != nil {
			return 0, err
		}
		return n, nil
	}
	return 0, fmt.Errorf("%s: 未找到", key)
}
