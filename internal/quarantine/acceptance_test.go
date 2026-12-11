package quarantine

import (
	"errors"
	"fmt"
	"runtime"
	"testing"
)

// 题面给出的事故数字与验收阈值。
const (
	// ticketSilentEmpty 隔离区里被标为静默异常、却没写原因的对象数。
	ticketSilentEmpty = 1200
	// ticketHandledOK 同批中被正确处理（手续完备、经批准放行）的对象数。
	ticketHandledOK = 300
	// acceptWorkers / acceptRounds 并发放行演练规模（与同批工单验收同量级）。
	acceptWorkers = 16
	acceptRounds  = 40
	// latencyRounds 判定测速重复轮数：1500 * 2000 = 300 万次判定。
	latencyRounds = 2000
)

// ticketDataset 构造题面批次：
//   - ID 1..1200：Silent=true 且 Reason 恒为空（事故中的静默异常对象）；
//   - ID 1201..1500：非静默、带明确原因的 300 个对象（事故中被正确处理的人口）。
func ticketDataset() []Item {
	items := make([]Item, 0, ticketSilentEmpty+ticketHandledOK)
	for i := 0; i < ticketSilentEmpty; i++ {
		items = append(items, Item{ID: i + 1, Silent: true})
	}
	for i := 0; i < ticketHandledOK; i++ {
		items = append(items, Item{
			ID:     ticketSilentEmpty + 1 + i,
			Silent: false,
			Reason: fmt.Sprintf("manual-review-%04d", i),
		})
	}
	return items
}

func heldIDsOf(n int) []int {
	ids := make([]int, n)
	for i := range ids {
		ids[i] = i + 1
	}
	return ids
}

func goodIDsOf(start, n int) []int {
	ids := make([]int, n)
	for i := range ids {
		ids[i] = start + i
	}
	return ids
}

// TestTicketAcceptance 逐条复现工单验收口径：
//  1. 1200 个静默且原因为空的对象全部判定隔离、入库即 HELD；
//  2. 对 1200 个对象的（含批准位为真的）放行尝试全部被拒，误放回为 0；
//  3. 300 个手续完备对象在 16×40 并发风暴下每个恰好放行一次，重复尝试幂等拒绝；
//  4. 并发观测到的状态与台账权威状态一致，快照无撕裂、违反数为 0（-race 下同样通过）；
//  5. 最终对账：HELD=1200、RELEASED=300、PENDING=0，ID 集合精确吻合。
func TestTicketAcceptance(t *testing.T) {
	items := ticketDataset()
	heldIDs := heldIDsOf(ticketSilentEmpty)
	goodIDs := goodIDsOf(ticketSilentEmpty+1, ticketHandledOK)

	// ---------- [1/5] 无状态判定：1200 隔离 / 300 可恢复 ----------
	v := Evaluate(items)
	if v.Total != ticketSilentEmpty+ticketHandledOK {
		t.Fatalf("批次总数异常：%d", v.Total)
	}
	if v.Hold != ticketSilentEmpty || v.Eligible != ticketHandledOK {
		t.Fatalf("判定分流异常：Hold=%d Eligible=%d（期望 %d/%d）",
			v.Hold, v.Eligible, ticketSilentEmpty, ticketHandledOK)
	}
	if len(v.HoldIDs) != ticketSilentEmpty {
		t.Fatalf("隔离 ID 列表长度异常：%d", len(v.HoldIDs))
	}
	for _, it := range items[:ticketSilentEmpty] {
		if !ShouldHold(it) {
			t.Fatalf("静默空原因对象 ID=%d 未被判隔离", it.ID)
		}
		if Releasable(it, true) {
			t.Fatalf("静默空原因对象 ID=%d 即使 approved=true 也不应可恢复", it.ID)
		}
	}
	for _, it := range items[ticketSilentEmpty:] {
		if ShouldHold(it) {
			t.Fatalf("手续完备对象 ID=%d（Reason=%q）被误判隔离", it.ID, it.Reason)
		}
		if !Releasable(it, true) {
			t.Fatalf("手续完备对象 ID=%d 批准后应可恢复", it.ID)
		}
	}
	t.Logf("[1/5] 判定分流正确：静默空原因 %d 个全部 HOLD，手续完备 %d 个 ELIGIBLE",
		ticketSilentEmpty, ticketHandledOK)

	// ---------- [2/5] 入库分流与事故口径的顺序安全闸门 ----------
	z := NewZone()
	rep := z.Ingest(items)
	if rep.Ingested != 1500 || rep.Held != 1200 || rep.Pending != 300 || rep.Duplicate != 0 {
		t.Fatalf("入库分流报告异常：%+v", rep)
	}
	falseReleases := 0
	for _, id := range heldIDs {
		st, ok := z.Status(id)
		if !ok || st != StatusHeld {
			t.Fatalf("入库后隔离对象 ID=%d 状态=%s ok=%v", id, st, ok)
		}
		// 模拟事故中最危险的调用：带着批准位直接放回。
		res, err := z.Release(id, true)
		if !errors.Is(err, ErrHoldBlocked) || res.Outcome != OutcomeHoldBlocked {
			t.Fatalf("ID=%d 放行未被隔离闸门拒绝：res=%+v err=%v", id, res, err)
		}
		st, _ = z.Status(id)
		if st != StatusHeld {
			falseReleases++
			t.Errorf("ID=%d 在放行尝试后状态退化为 %s（误放回）", id, st)
		}
	}
	if falseReleases != 0 {
		t.Fatalf("顺序闸门阶段误放回 %d 个，要求为 0", falseReleases)
	}
	t.Logf("[2/5] 入库即隔离 %d 个；%d 次带批准的放行尝试全部 HOLD_BLOCKED，误放回=0",
		ticketSilentEmpty, ticketSilentEmpty)

	// ---------- [3/5] 并发放行 + 并发观测一致性 ----------
	camp := RunReleaseCampaign(z, goodIDs, heldIDs, acceptWorkers, acceptRounds)
	t.Logf("[3/5] 并发演练：%d worker×%d 轮；合规调用=%d 成功=%d 重复=%d；"+
		"隔离对抗调用=%d 全拒；观测=%d 快照=%d 违反=%d",
		acceptWorkers, acceptRounds,
		camp.GoodAttempts, camp.Released, camp.Duplicate,
		camp.HeldAttempts, camp.Observations, camp.Snapshots, camp.Violations)

	if camp.Violations != 0 {
		t.Fatalf("并发观测状态一致性违反 %d 次，样例：%v", camp.Violations, camp.Samples)
	}
	if camp.OtherOutcomes != 0 {
		t.Fatalf("出现预期外的放行结论 %d 次", camp.OtherOutcomes)
	}
	wantGoodAttempts := int64(acceptWorkers * acceptRounds * ticketHandledOK)
	wantHeldAttempts := int64(acceptWorkers * acceptRounds * ticketSilentEmpty)
	if camp.GoodAttempts != wantGoodAttempts || camp.HeldAttempts != wantHeldAttempts {
		t.Fatalf("演练调用量异常：good=%d/%d held=%d/%d",
			camp.GoodAttempts, wantGoodAttempts, camp.HeldAttempts, wantHeldAttempts)
	}
	if camp.Released != int64(ticketHandledOK) {
		t.Fatalf("合规人口成功放行数=%d，应恰为 %d（每个 ID 恰好一次）",
			camp.Released, ticketHandledOK)
	}
	wantDuplicate := wantGoodAttempts - ticketHandledOK
	if camp.Duplicate != wantDuplicate {
		t.Fatalf("重复放行计数=%d，期望 %d", camp.Duplicate, wantDuplicate)
	}
	if camp.HoldBlocked != wantHeldAttempts {
		t.Fatalf("隔离对抗拒绝数=%d，应全部 %d 次被拒", camp.HoldBlocked, wantHeldAttempts)
	}
	if camp.Observations == 0 || camp.Snapshots == 0 {
		t.Fatal("并发观测没有真正执行")
	}

	// ---------- [4/5] 台账最终对账 + 快照 ID 集合精确核对 ----------
	st := z.Stats()
	// 顺序阶段 1200 次 + 并发阶段 768000 次隔离拒绝。
	wantHoldBlocked := int64(ticketSilentEmpty) + wantHeldAttempts
	if st.Total != 1500 || st.Held != 1200 || st.Pending != 0 || st.Released != 300 {
		t.Fatalf("最终计数异常：%+v", st)
	}
	if int64(st.HoldBlocked) != wantHoldBlocked {
		t.Fatalf("HoldBlocked 计数=%d，期望 %d", st.HoldBlocked, wantHoldBlocked)
	}
	if int64(st.Duplicate) != wantDuplicate || st.NotApproved != 0 || st.NotFound != 0 {
		t.Fatalf("其余计数异常：%+v", st)
	}
	snap := z.Snapshot()
	heldSet := map[int]bool{}
	releasedSet := map[int]bool{}
	for _, v := range snap {
		switch v.Status {
		case StatusHeld:
			heldSet[v.ID] = true
		case StatusReleased:
			releasedSet[v.ID] = true
		case StatusPending:
			t.Fatalf("最终仍有 Pending 对象 ID=%d", v.ID)
		}
	}
	if len(heldSet) != ticketSilentEmpty {
		t.Fatalf("快照 HELD 集合大小=%d", len(heldSet))
	}
	if len(releasedSet) != ticketHandledOK {
		t.Fatalf("快照 RELEASED 集合大小=%d", len(releasedSet))
	}
	for _, id := range heldIDs {
		if !heldSet[id] || releasedSet[id] {
			t.Fatalf("隔离 ID=%d 的最终归属错误", id)
		}
	}
	for _, id := range goodIDs {
		if !releasedSet[id] || heldSet[id] {
			t.Fatalf("合规 ID=%d 的最终归属错误", id)
		}
	}
	t.Logf("[4/5] 最终对账一致：HELD=%d（ID 1..1200）、RELEASED=%d（ID 1201..1500）、"+
		"HoldBlocked=%d、Duplicate=%d",
		st.Held, st.Released, st.HoldBlocked, st.Duplicate)

	// 终态幂等：再放一次两类对象，结论不变、计数只增加对应拒绝。
	if _, err := z.Release(goodIDs[0], true); !errors.Is(err, ErrAlreadyReleased) {
		t.Fatalf("已放行对象重复调用应返回 ErrAlreadyReleased，got %v", err)
	}
	if _, err := z.Release(heldIDs[0], true); !errors.Is(err, ErrHoldBlocked) {
		t.Fatalf("隔离对象终态仍应被拒，got %v", err)
	}
	st2 := z.Stats()
	if st2.Released != 300 || st2.Held != 1200 {
		t.Fatalf("终态幂等调用改变了归属：%+v", st2)
	}
	t.Logf("[5/5] 终态重复放行幂等：合规对象→DUPLICATE，隔离对象→HOLD_BLOCKED，归属不变")
}

// TestDecisionLatencyBudget 验证单对象判定耗时在 0.02ms（20000ns）预算内。
// 口径为 300 万次判定的聚合平均（与 benchmark ns/op 一致），并交叉校验
// 判定次数与隔离命中数，防止编译器优化掉热路径。
func TestDecisionLatencyBudget(t *testing.T) {
	items := ticketDataset()
	rep := MeasureShouldHold(items, latencyRounds)
	avgUS := rep.AvgNS / 1000
	avgMS := rep.AvgNS / 1e6
	t.Logf("判定延迟：calls=%d avg=%.3f ns/op（%.6f µs/次 = %.9f ms/次），逐次采样 min=%d ns max=%d ns；预算=20000 ns = 20 µs = 0.02 ms",
		rep.Calls, rep.AvgNS, avgUS, avgMS, rep.MinNS, rep.MaxNS)

	if rep.HoldCheck != ticketSilentEmpty*latencyRounds {
		t.Fatalf("测速校验和异常：HoldCheck=%d，期望 %d（热路径可能被优化或数据集错误）",
			rep.HoldCheck, ticketSilentEmpty*latencyRounds)
	}
	if !rep.WithinLatencyBudget() {
		t.Fatalf("判定平均耗时 %.2f ns 超过 0.02ms 预算（%d ns）", rep.AvgNS, LatencyBudgetNS)
	}
	// 留足工程余量：实现应比预算快两个数量级以上；若退化到 2000ns 以上也应告警。
	if rep.AvgNS > 2_000 {
		t.Fatalf("判定平均耗时 %.2f ns 超出预期的高性能区间（>2000ns），请检查热路径", rep.AvgNS)
	}
}

// TestEmptyReasonBoundary 锁定“原因为空”这一边界的精确语义，防止修复退化：
// 规则严格为 Silent && Reason==""；既不能把非空原因误判为空，也不能让
// 空原因在任何路径下绕过隔离。
func TestEmptyReasonBoundary(t *testing.T) {
	cases := []struct {
		name               string
		item               Item
		hold               bool
		releasableApproved bool
	}{
		{"静默且原因严格为空", Item{ID: 1, Silent: true, Reason: ""}, true, false},
		{"静默且原因非空", Item{ID: 2, Silent: true, Reason: "已复核：误报"}, false, true},
		{"非静默且原因为空", Item{ID: 3, Silent: false, Reason: ""}, false, true},
		{"非静默且有原因", Item{ID: 4, Silent: false, Reason: "scanned"}, false, true},
		{"原因仅空白字符不算空字符串契约", Item{ID: 5, Silent: true, Reason: "   "}, false, true},
		{"原因含空字符串但带内容", Item{ID: 6, Silent: true, Reason: "\t记录\t"}, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ShouldHold(tc.item); got != tc.hold {
				t.Fatalf("ShouldHold=%v，期望 %v（Reason=%q）", got, tc.hold, tc.item.Reason)
			}
			if got := Releasable(tc.item, true); got != tc.releasableApproved {
				t.Fatalf("Releasable(approved=true)=%v，期望 %v", got, tc.releasableApproved)
			}
			// 未批准时，任何规则上可恢复的对象都不得放行。
			if !tc.hold && Releasable(tc.item, false) {
				t.Fatalf("未批准对象 ID=%d 不应可恢复", tc.item.ID)
			}
		})
	}
}

// TestZoneApprovalGateAndNotFound 覆盖台账的批准闸门、未知 ID 与重复入库。
func TestZoneApprovalGateAndNotFound(t *testing.T) {
	z := NewZone()
	if _, err := z.Release(404, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("未知 ID 应返回 ErrNotFound，got %v", err)
	}

	good := Item{ID: 100, Silent: false, Reason: "ok"}
	bad := Item{ID: 101, Silent: true}
	if rep := z.Ingest([]Item{good, bad, good}); rep.Ingested != 2 || rep.Duplicate != 1 {
		t.Fatalf("重复 ID 处理异常：%+v", rep)
	}

	res, err := z.Release(100, false)
	if !errors.Is(err, ErrNotApproved) || res.Outcome != OutcomeNotApproved {
		t.Fatalf("未批准应拒绝：res=%+v err=%v", res, err)
	}
	if st, _ := z.Status(100); st != StatusPending {
		t.Fatalf("未批准后状态应为 PENDING，got %s", st)
	}
	if _, err := z.Release(100, true); err != nil {
		t.Fatalf("批准后应放行成功：%v", err)
	}
	if _, err := z.Release(100, true); !errors.Is(err, ErrAlreadyReleased) {
		t.Fatalf("二次放行应返回 ErrAlreadyReleased，got %v", err)
	}
	if _, err := z.Release(101, false); !errors.Is(err, ErrHoldBlocked) {
		t.Fatalf("隔离对象即使不批准也应是 HoldBlocked（规则先于批准），got %v", err)
	}
	if st, _ := z.Status(101); st != StatusHeld {
		t.Fatalf("隔离对象状态应为 HELD，got %s", st)
	}

	st := z.Stats()
	if st.Total != 2 || st.Released != 1 || st.Held != 1 || st.Pending != 0 {
		t.Fatalf("台账计数异常：%+v", st)
	}
	// 触发一次 GC，确保测试进程在内存用例前状态干净（不强制回收）。
	runtime.GC()
}
