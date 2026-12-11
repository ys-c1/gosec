package token

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// checkPerfBudgetNs 是验收要求的单次校验耗时上限：0.02ms = 20000ns。
const checkPerfBudgetNs = 20_000

// expireAt 仅供测试：读取某条记录的到期时间戳。
func (r *Registry) expireAt(id string) int64 {
	r.mu.RLock()
	e := r.m[id]
	r.mu.RUnlock()
	return e.expire
}

func TestIssueAndCheck(t *testing.T) {
	r := NewRegistry()
	if err := r.Issue("t1", time.Hour); err != nil {
		t.Fatalf("签发失败：%v", err)
	}
	if !r.Check("t1", 0) {
		t.Fatal("有效期内应可用")
	}
	if r.Check("unknown", 0) {
		t.Fatal("未知令牌必须拒绝")
	}
	if r.Check("", 0) {
		t.Fatal("空 ID 必须拒绝")
	}
	if err := r.Issue("t1", time.Hour); !errors.Is(err, ErrExists) {
		t.Fatalf("重复签发应返回 ErrExists，得到 %v", err)
	}
	if err := r.Issue("", time.Hour); !errors.Is(err, ErrEmptyID) {
		t.Fatalf("空 ID 应返回 ErrEmptyID，得到 %v", err)
	}
}

func TestRevokeImmediate(t *testing.T) {
	r := NewRegistry()
	if err := r.Issue("tok", time.Hour); err != nil {
		t.Fatal(err)
	}
	// 验收点：吊销立即生效，失效令牌可用次数为 0。
	r.Revoke("tok")
	if r.Check("tok", 0) {
		t.Fatal("吊销后必须立即不可用")
	}
	if r.RemainingUses("tok", 0) != 0 {
		t.Fatal("失效令牌剩余可用次数必须为 0")
	}
	// 吊销幂等：重复吊销不改变状态，也不报错。
	r.Revoke("tok")
	r.Revoke("")
	if r.Check("tok", 0) {
		t.Fatal("重复吊销后仍须不可用")
	}
	// 吊销不存在的 ID 不应凭空造出记录。
	before := r.Len()
	r.Revoke("ghost")
	if r.Len() != before {
		t.Fatalf("吊销未知 ID 不应增加记录数：before=%d after=%d", before, r.Len())
	}
}

func TestRevokeAfterManyChecks(t *testing.T) {
	// 回归题述故障：旧实现里吊销前的 1200 次成功不会影响吊销语义，
	// 第 1201 次（吊销之后）必须被拒。
	r := NewRegistry()
	if err := r.Issue("hot", time.Hour); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1200; i++ {
		if !r.Check("hot", 0) {
			t.Fatalf("第 %d 次校验在吊销前应成功", i+1)
		}
	}
	r.Revoke("hot")
	for i := 0; i < 300; i++ {
		if r.Check("hot", 0) {
			t.Fatalf("吊销后第 %d 次校验必须失败", i+1)
		}
		if r.RemainingUses("hot", 0) != 0 {
			t.Fatal("吊销后剩余次数恒为 0")
		}
	}
}

func TestExpiry(t *testing.T) {
	r := NewRegistry()
	base := time.Unix(1_000_000, 0).UnixNano()
	if err := r.Issue("short", time.Second); err != nil {
		t.Fatal(err)
	}
	// ttl<=0 签发即失效。
	if err := r.Issue("dead", 0); err != nil {
		t.Fatal(err)
	}
	if r.Check("dead", base) {
		t.Fatal("零 TTL 令牌签发即失效")
	}
	if !r.Check("short", base) {
		t.Fatal("未过期应可用")
	}
	// 取内部 expire 边界做确定性断言：到期时刻即不可用。
	exp := r.expireAt("short")
	if r.Check("short", exp) {
		t.Fatal("到期时刻必须不可用")
	}
	if !r.Check("short", exp-1) {
		t.Fatal("到期前一刻应可用，此处断言失败说明边界写反")
	}
}

func TestLogout(t *testing.T) {
	// 验收点：有效期内被登出的会话不能再读数据。
	r := NewRegistry()
	if err := r.Issue("sess-9", 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if !r.Check("sess-9", 0) {
		t.Fatal("登出前会话应有效")
	}
	r.Logout("sess-9")
	for i := 0; i < 300; i++ {
		if r.Check("sess-9", 0) {
			t.Fatalf("登出后第 %d 次读数据必须被拒", i+1)
		}
	}
}

func TestPurge(t *testing.T) {
	r := NewRegistry()
	base := time.Unix(2_000_000, 0).UnixNano()
	_ = r.Issue("alive", time.Hour)
	_ = r.Issue("stale", time.Microsecond)
	_ = r.Issue("cancelled", time.Hour)
	r.Revoke("cancelled")

	// 等 stale 确实过期。
	time.Sleep(2 * time.Millisecond)
	removed := r.Purge(0)
	if removed != 2 {
		t.Fatalf("应清掉 1 个过期 + 1 个吊销，实际 %d", removed)
	}
	if r.Len() != 1 {
		t.Fatalf("清理后应剩 1 条，实际 %d", r.Len())
	}
	if !r.Check("alive", base) {
		t.Fatal("有效令牌不应被清理")
	}
	if n := r.Purge(0); n != 0 {
		t.Fatalf("无垃圾时应返回 0，实际 %d", n)
	}
}

// TestRevokeLinearizationPoint 验证线性化点：
// Revoke 一旦返回，happens-after 它的 Check 绝不可能成功。
func TestRevokeLinearizationPoint(t *testing.T) {
	r := NewRegistry()
	const n = 4096
	for i := 0; i < n; i++ {
		if err := r.Issue(fmt.Sprintf("tok-%d", i), time.Hour); err != nil {
			t.Fatal(err)
		}
	}

	var allowedAfterRevoke atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("tok-%d", i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start // 所有 goroutine 同时起跑，制造吊销与请求的边界
			r.Revoke(id)
			// 这一行严格 happens-after Revoke 返回，只许失败。
			if r.Check(id, 0) {
				allowedAfterRevoke.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := allowedAfterRevoke.Load(); got != 0 {
		t.Fatalf("发现 %d 次吊销返回后的校验仍成功，线性化被破坏", got)
	}
	// 全部吊销后再扫一遍：零放行。
	var leaks int64
	for i := 0; i < n; i++ {
		if r.Check(fmt.Sprintf("tok-%d", i), 0) {
			leaks++
		}
	}
	if leaks != 0 {
		t.Fatalf("全量吊销后仍有 %d 张令牌可用", leaks)
	}
}

// TestConcurrentConsistency 在持续并发校验的同时分批吊销，
// 每张令牌的观测序列只允许 成功…成功→失败…失败，不允许失败后翻回成功。
func TestConcurrentConsistency(t *testing.T) {
	r := NewRegistry()
	const tokens = 256
	ids := make([]string, tokens)
	for i := range ids {
		ids[i] = fmt.Sprintf("c-%d", i)
		if err := r.Issue(ids[i], time.Hour); err != nil {
			t.Fatal(err)
		}
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	var invalidAllowed atomic.Int64 // 吊销后仍放行的次数（必须为 0）
	var sawRevived atomic.Int64     // 观测到失败后又成功的次数（必须为 0）

	// 读者：记录每张令牌是否已见过失败，失败之后再成功即状态倒退。
	var seenFail [tokens]atomic.Bool
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				for i, id := range ids {
					ok := r.Check(id, 0)
					if !ok {
						seenFail[i].Store(true)
						continue
					}
					if seenFail[i].Load() {
						sawRevived.Add(1)
					}
				}
			}
		}()
	}

	// 吊销者：逐个吊销，每张吊销后立刻验一次，不许成功。
	wg.Add(1)
	go func() {
		defer wg.Done()
		for _, id := range ids {
			r.Revoke(id)
			if r.Check(id, 0) {
				invalidAllowed.Add(1)
			}
		}
	}()

	// 写者：并发签发/清理新令牌，验证多写者 CAS 路径不丢状态。
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 512; j++ {
			id := fmt.Sprintf("extra-%d", j)
			if err := r.Issue(id, time.Millisecond); err != nil {
				t.Errorf("并发签发失败：%v", err)
				return
			}
			r.Check(id, 0)
		}
	}()

	// 让混战跑一会儿再收。
	wg.Add(1)
	go func() {
		defer wg.Done()
		deadline := time.Now().Add(100 * time.Millisecond)
		for time.Now().Before(deadline) {
			r.Purge(0)
		}
	}()

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()

	if g := invalidAllowed.Load(); g != 0 {
		t.Fatalf("吊销后立即校验有 %d 次放行", g)
	}
	if g := sawRevived.Load(); g != 0 {
		t.Fatalf("观测到 %d 次状态倒退（失效后重新有效）", g)
	}
	for _, id := range ids {
		if r.Check(id, 0) {
			t.Fatalf("令牌 %s 最终应为失效", id)
		}
		if r.RemainingUses(id, 0) != 0 {
			t.Fatalf("令牌 %s 剩余次数应为 0", id)
		}
	}
}

// TestIssueRevokeInterleave 针对最尖锐的边界：同一 ID 上
// Issue 与 Revoke 并发交错。无论谁先线性化，最终状态必须自洽——
// 令牌存在则必然已吊销，且 Check 永不放行吊销后的状态。
func TestIssueRevokeInterleave(t *testing.T) {
	const rounds = 200
	for round := 0; round < rounds; round++ {
		r := NewRegistry()
		id := "edge"
		start := make(chan struct{})
		var wg sync.WaitGroup

		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_ = r.Issue(id, time.Hour)
		}()
		go func() {
			defer wg.Done()
			<-start
			r.Revoke(id) // 可能先于 Issue 到达，此时应为空操作
		}()
		close(start)
		wg.Wait()

		// 自洽性断言：Issue 一定成功（Revoke 不占 ID），
		// 而最终 Check 结果只取决于 Revoke 是否在 Issue 之后线性化；
		// 无论哪种，都不允许出现“记录存在但状态矛盾”。
		if r.Len() != 1 {
			t.Fatalf("第 %d 轮：应收敛到 1 条记录，实际 %d", round, r.Len())
		}
		// 再吊销一次收尾：此后必须稳定失效，重复 100 次校验零放行。
		r.Revoke(id)
		for i := 0; i < 100; i++ {
			if r.Check(id, 0) {
				t.Fatalf("第 %d 轮：最终吊销后第 %d 次校验被放行", round, i)
			}
		}
		if r.RemainingUses(id, 0) != 0 {
			t.Fatalf("第 %d 轮：剩余次数应为 0", round)
		}
	}
}
