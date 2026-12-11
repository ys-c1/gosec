package ptrace

import (
	"sync"
	"sync/atomic"
	"testing"
)

// TestDecisionForScopeMatchesPermit 保证新执行层与骨架既有 Permit 谓词
// 在 Scope 的全部 8 种组合上逐组合一致，旧调用方语义不被破坏。
func TestDecisionForScopeMatchesPermit(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		for _, sameUID := range []bool{false, true} {
			for _, priv := range []bool{false, true} {
				s := Scope{Allowed: allowed, SameUID: sameUID, Priv: priv}
				got := DecisionForScope(s)
				want := Permit(s)
				if got.Allow != want {
					t.Fatalf("Scope=%+v: DecisionForScope.Allow=%v 与 Permit=%v 不一致（reason=%s）",
						s, got.Allow, want, got.Reason)
				}
				if Denied(s) != !want {
					t.Fatalf("Scope=%+v: Denied 与 Permit 不互补", s)
				}
			}
		}
	}
}

func TestDefaultGateBoundary(t *testing.T) {
	holder := NewKeyHolder(HolderUID, HolderPID, TicketKey)
	g := NewGate(DefaultConfig())

	// 验收边界：同用户、不同进程（PID 不同）必须放行。
	sameUIDDiffPID := AttachRequest{
		Caller: Creds{UID: HolderUID, GID: HolderUID, PID: 51001},
		Target: holder.Creds(),
	}
	d := g.Decide(sameUIDDiffPID)
	if !d.Allow || d.Reason != ReasonAllowSameUID {
		t.Fatalf("同 UID 不同 PID 应放行，got %+v", d)
	}

	// 同 UID 且同 PID（自身）也放行。
	self := AttachRequest{Caller: Creds{UID: HolderUID, PID: HolderPID}, Target: holder.Creds()}
	if d := g.Decide(self); !d.Allow {
		t.Fatalf("同凭据自身附加应放行，got %+v", d)
	}

	// 漏洞本质：同机但不同 UID、无特权，必须拒绝。
	for i := 0; i < 1200; i++ {
		req := AttachRequest{Caller: attackCaller(i), Target: holder.Creds()}
		d := g.Decide(req)
		if d.Allow || d.Reason != ReasonDenyDifferentUID {
			t.Fatalf("第 %d 个跨 UID 附加应拒绝，got %+v", i, d)
		}
	}

	// CAP_SYS_PTRACE 是跨 UID 的合法特权通道。
	priv := AttachRequest{
		Caller: Creds{UID: AttackerUIDBase, PID: 30001, CapSysPtrace: true},
		Target: holder.Creds(),
	}
	if d := g.Decide(priv); !d.Allow || d.Reason != ReasonAllowCap {
		t.Fatalf("CAP_SYS_PTRACE 应放行，got %+v", d)
	}
}

func TestModeMatrix(t *testing.T) {
	target := Creds{UID: 1000, PID: 7331}
	cases := []struct {
		name  string
		cfg   Config
		req   AttachRequest
		allow bool
		why   Reason
	}{
		{"默认同UID异PID", DefaultConfig(), AttachRequest{Caller: Creds{UID: 1000, PID: 9001}, Target: target}, true, ReasonAllowSameUID},
		{"默认异UID", DefaultConfig(), AttachRequest{Caller: Creds{UID: 2000, PID: 9002}, Target: target}, false, ReasonDenyDifferentUID},
		{"默认cap异UID", DefaultConfig(), AttachRequest{Caller: Creds{UID: 2000, CapSysPtrace: true}, Target: target}, true, ReasonAllowCap},
		{"CapOnly同UID无cap", Config{Enabled: true, Mode: ModeCapOnly}, AttachRequest{Caller: Creds{UID: 1000}, Target: target}, false, ReasonDenyMissingCap},
		{"CapOnly cap", Config{Enabled: true, Mode: ModeCapOnly}, AttachRequest{Caller: Creds{UID: 2000, CapSysPtrace: true}, Target: target}, true, ReasonAllowCap},
		{"Parent同UID非祖先", Config{Enabled: true, Mode: ModeParent}, AttachRequest{Caller: Creds{UID: 1000, PID: 9003}, Target: target, Ancestor: false}, false, ReasonDenyNotAncestor},
		{"Parent同UID祖先", Config{Enabled: true, Mode: ModeParent}, AttachRequest{Caller: Creds{UID: 1000, PID: 9004}, Target: target, Ancestor: true}, true, ReasonAllowParent},
		{"Parent异UID祖先仍拒", Config{Enabled: true, Mode: ModeParent}, AttachRequest{Caller: Creds{UID: 2000}, Target: target, Ancestor: true}, false, ReasonDenyDifferentUID},
		{"Parent cap", Config{Enabled: true, Mode: ModeParent}, AttachRequest{Caller: Creds{UID: 2000, CapSysPtrace: true}, Target: target}, true, ReasonAllowCap},
		{"开关关闭失败关闭", Config{Enabled: false, Mode: ModeSameUser}, AttachRequest{Caller: Creds{UID: 1000}, Target: target}, false, ReasonDenyPolicyDisabled},
		{"DenyAll即使cap", Config{Enabled: true, Mode: ModeDenyAll}, AttachRequest{Caller: Creds{UID: 1000, CapSysPtrace: true}, Target: target}, false, ReasonDenyPolicyDisabled},
		{"错误档同机异UID放行", MisconfiguredConfig(), AttachRequest{Caller: Creds{UID: 2000}, Target: target}, true, ReasonAllowSameHostLegacy},
		{"错误档开关关闭仍拒绝", Config{Enabled: false, Mode: ModeSameHostLegacy}, AttachRequest{Caller: Creds{UID: 2000}, Target: target}, false, ReasonDenyPolicyDisabled},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := NewGate(tc.cfg).Decide(tc.req)
			if d.Allow != tc.allow || d.Reason != tc.why {
				t.Fatalf("got %+v，want allow=%v reason=%s", d, tc.allow, tc.why)
			}
		})
	}
}

func TestGateCounters(t *testing.T) {
	g := NewGate(DefaultConfig())
	holder := NewKeyHolder(HolderUID, HolderPID, TicketKey)
	for i := 0; i < 100; i++ {
		_, d := g.Attach(holder, attackCaller(i), false)
		if d.Allow {
			t.Fatalf("攻击流量不应放行，i=%d", i)
		}
	}
	for i := 0; i < 50; i++ {
		caller := Creds{UID: HolderUID, PID: BoundaryPIDBase + i}
		if _, d := g.Attach(holder, caller, false); !d.Allow {
			t.Fatalf("同用户边界应放行，i=%d reason=%s", i, d.Reason)
		}
	}
	checks, allowed, denied := g.Counters()
	if checks != 150 || allowed != 50 || denied != 100 {
		t.Fatalf("计数错误：checks=%d allowed=%d denied=%d", checks, allowed, denied)
	}
	if got := g.Config(); got != DefaultConfig() {
		t.Fatalf("配置被改动：%+v", got)
	}
}

// TestConcurrentDecisionsConsistent 验证同一不可变策略下，
// 任意并发观测对同一请求矩阵给出完全一致的判定向量。
func TestConcurrentDecisionsConsistent(t *testing.T) {
	g := NewGate(DefaultConfig())
	holder := NewKeyHolder(HolderUID, HolderPID, TicketKey)
	reqs := []AttachRequest{
		{Caller: Creds{UID: HolderUID, PID: 6001}, Target: holder.Creds()},
		{Caller: Creds{UID: HolderUID, PID: 6002}, Target: holder.Creds()},
		{Caller: attackCaller(0), Target: holder.Creds()},
		{Caller: attackCaller(1199), Target: holder.Creds()},
		{Caller: Creds{UID: AttackerUIDBase + 5, CapSysPtrace: true}, Target: holder.Creds()},
	}
	want := make([]Decision, len(reqs))
	for i, req := range reqs {
		want[i] = g.Decide(req)
	}

	const workers, rounds = 32, 200
	var wg sync.WaitGroup
	var mismatch atomic.Int64
	start := make(chan struct{})
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for r := 0; r < rounds; r++ {
				for j, req := range reqs {
					if got := g.Decide(req); got != want[j] {
						mismatch.Add(1)
					}
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	if mismatch.Load() != 0 {
		t.Fatalf("并发观测出现 %d 次判定分歧", mismatch.Load())
	}
}

// TestConcurrentAttackStorm 验证高并发跨用户附加下放行计数恒为 0，
// 且原子计数与实际结果一致（本测试在 -race 下同样必须干净）。
func TestConcurrentAttackStorm(t *testing.T) {
	g := NewGate(DefaultConfig())
	holder := NewKeyHolder(HolderUID, HolderPID, TicketKey)
	const workers, per = 64, 200
	var wg sync.WaitGroup
	var allowed, denied atomic.Int64
	start := make(chan struct{})
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-start
			for i := 0; i < per; i++ {
				idx := w*per + i
				d := g.Authorize(AttachRequest{Caller: attackCaller(idx % TicketAttachments), Target: holder.Creds()})
				if d.Allow {
					allowed.Add(1)
				} else {
					denied.Add(1)
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()
	if allowed.Load() != 0 {
		t.Fatalf("并发风暴中有 %d 次非授权附加被放行", allowed.Load())
	}
	if denied.Load() != int64(workers*per) {
		t.Fatalf("拒绝计数=%d，want %d", denied.Load(), workers*per)
	}
	c, a, d := g.Counters()
	if c != uint64(workers*per) || a != 0 || d != uint64(workers*per) {
		t.Fatalf("Gate 计数器不一致：%d/%d/%d", c, a, d)
	}
}
