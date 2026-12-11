package ptrace

import "testing"

// 包级 sink 防止编译器把基准循环中的判定优化掉。
var (
	benchDecision Decision
	benchAllow    bool
)

func BenchmarkPermit(b *testing.B) {
	s := Scope{Allowed: true, SameUID: true}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		benchAllow = Permit(s)
	}
}

func BenchmarkGateDecideSameUIDBoundary(b *testing.B) {
	g := NewGate(DefaultConfig())
	req := AttachRequest{Caller: Creds{UID: HolderUID, PID: 51000}, Target: Creds{UID: HolderUID, PID: HolderPID}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		benchDecision = g.Decide(req)
	}
}

func BenchmarkGateDecideDifferentUIDAttack(b *testing.B) {
	g := NewGate(DefaultConfig())
	req := AttachRequest{Caller: attackCaller(0), Target: Creds{UID: HolderUID, PID: HolderPID}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		benchDecision = g.Decide(req)
	}
}

func BenchmarkGateDecideCapPrivileged(b *testing.B) {
	g := NewGate(DefaultConfig())
	req := AttachRequest{Caller: Creds{UID: AttackerUIDBase, PID: 30001, CapSysPtrace: true}, Target: Creds{UID: HolderUID, PID: HolderPID}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		benchDecision = g.Decide(req)
	}
}

// BenchmarkGateAuthorize 包含原子计数，是真实附加入口的开销口径。
func BenchmarkGateAuthorizeAttack(b *testing.B) {
	g := NewGate(DefaultConfig())
	req := AttachRequest{Caller: attackCaller(0), Target: Creds{UID: HolderUID, PID: HolderPID}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		benchDecision = g.Authorize(req)
	}
}

// BenchmarkDecisionLatencyReplay 直接复现验收里的批量测量路径。
func BenchmarkDecisionLatencyReplay(b *testing.B) {
	g := NewGate(DefaultConfig())
	reqs := []AttachRequest{
		{Caller: Creds{UID: HolderUID, PID: 6001}, Target: Creds{UID: HolderUID, PID: HolderPID}},
		{Caller: attackCaller(0), Target: Creds{UID: HolderUID, PID: HolderPID}},
		{Caller: Creds{UID: AttackerUIDBase + 5, CapSysPtrace: true}, Target: Creds{UID: HolderUID, PID: HolderPID}},
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		benchDecision = g.Decide(reqs[i%len(reqs)])
	}
}
