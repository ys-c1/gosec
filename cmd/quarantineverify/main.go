// Command quarantineverify 是“静默异常空原因对象被误放回生产”工单的
// 端到端验收回放。它用题面数字（1200 个静默空原因对象、300 个手续完备
// 对象）真实跑一遍分流、顺序闸门、并发放行/观测、延迟与内存预算，
// 逐项打印 [PASS]/[FAIL]；全部通过时退出码为 0。
//
// 用法：
//
//	go run ./cmd/quarantineverify
//	make accept
package main

import (
	"fmt"
	"os"
	"runtime"
	"time"

	"gosec/internal/quarantine"
)

const (
	silentEmpty = 1200
	handledOK   = 300
	workers     = 16
	rounds      = 40
	latRounds   = 1000
)

type reporter struct {
	passes int
	fails  int
}

func (r *reporter) pass(format string, args ...any) {
	r.passes++
	fmt.Printf("[PASS] "+format+"\n", args...)
}

func (r *reporter) fail(format string, args ...any) {
	r.fails++
	fmt.Printf("[FAIL] "+format+"\n", args...)
}

func (r *reporter) check(cond bool, passMsg, failMsg string) {
	if cond {
		r.pass("%s", passMsg)
	} else {
		r.fail("%s", failMsg)
	}
}

func dataset() []quarantine.Item {
	items := make([]quarantine.Item, 0, silentEmpty+handledOK)
	for i := 0; i < silentEmpty; i++ {
		items = append(items, quarantine.Item{ID: i + 1, Silent: true})
	}
	for i := 0; i < handledOK; i++ {
		items = append(items, quarantine.Item{
			ID:     silentEmpty + 1 + i,
			Silent: false,
			Reason: fmt.Sprintf("manual-review-%04d", i),
		})
	}
	return items
}

func ids(from, n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = from + i
	}
	return out
}

func main() {
	fmt.Println("=== gosec quarantine 静默异常空原因工单验收回放 ===")
	fmt.Printf("时间(UTC): %s | Go: %s | OS: %s/%s | CPU: %d\n",
		time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.NumCPU())

	rep := &reporter{}
	items := dataset()
	heldIDs := ids(1, silentEmpty)
	goodIDs := ids(silentEmpty+1, handledOK)

	// 阶段 1：无状态判定分流。
	v := quarantine.Evaluate(items)
	rep.check(v.Hold == silentEmpty && v.Eligible == handledOK && v.Total == silentEmpty+handledOK,
		fmt.Sprintf("判定分流：%d 个静默空原因全部 HOLD，%d 个手续完备 ELIGIBLE（Hold=%d Eligible=%d）",
			silentEmpty, handledOK, v.Hold, v.Eligible),
		fmt.Sprintf("判定分流错误：Total=%d Hold=%d Eligible=%d", v.Total, v.Hold, v.Eligible))

	// 阶段 2：入库分流。
	z := quarantine.NewZone()
	ing := z.Ingest(items)
	rep.check(ing.Ingested == 1500 && ing.Held == 1200 && ing.Pending == 300 && ing.Duplicate == 0,
		fmt.Sprintf("入库分流：Ingested=%d Held=%d Pending=%d", ing.Ingested, ing.Held, ing.Pending),
		fmt.Sprintf("入库分流异常：%+v", ing))

	// 阶段 3：顺序安全闸门——1200 个对象带批准位逐个尝试放回，必须全拒。
	blocked := 0
	falseRelease := 0
	for _, id := range heldIDs {
		res, err := z.Release(id, true)
		if err == nil || res.Outcome != quarantine.OutcomeHoldBlocked {
			falseRelease++
			fmt.Printf("  [严重] ID=%d 放行未被拒绝：res=%+v err=%v\n", id, res, err)
			continue
		}
		blocked++
		if st, ok := z.Status(id); !ok || st != quarantine.StatusHeld {
			falseRelease++
			fmt.Printf("  [严重] ID=%d 拒绝后状态异常：%s ok=%v\n", id, st, ok)
		}
	}
	rep.check(blocked == silentEmpty && falseRelease == 0,
		fmt.Sprintf("顺序闸门：%d/%d 个静默空原因对象的带批准放行全部 HOLD_BLOCKED，误放回=0",
			blocked, silentEmpty),
		fmt.Sprintf("顺序闸门存在误放回：blocked=%d falseRelease=%d", blocked, falseRelease))

	// 阶段 4：并发放行 + 并发观测一致性。
	camp := quarantine.RunReleaseCampaign(z, goodIDs, heldIDs, workers, rounds)
	rep.check(camp.Violations == 0,
		fmt.Sprintf("并发观测状态一致：观测=%d 次、快照=%d 次、违反=0",
			camp.Observations, camp.Snapshots),
		fmt.Sprintf("并发观测违反 %d 次：%v", camp.Violations, camp.Samples))
	rep.check(camp.Released == handledOK && camp.OtherOutcomes == 0,
		fmt.Sprintf("300 个合规对象在 %d worker×%d 轮风暴下每个恰好放行一次：成功=%d 重复=%d",
			workers, rounds, camp.Released, camp.Duplicate),
		fmt.Sprintf("合规人口放行对账错误：Released=%d Duplicate=%d Other=%d",
			camp.Released, camp.Duplicate, camp.OtherOutcomes))
	wantHeldAttempts := int64(workers * rounds * silentEmpty)
	rep.check(camp.HoldBlocked == wantHeldAttempts && camp.HeldAttempts == wantHeldAttempts,
		fmt.Sprintf("并发对抗放行：%d 次对 1200 个隔离对象的尝试全部 HOLD_BLOCKED", wantHeldAttempts),
		fmt.Sprintf("并发隔离拒绝对账错误：Blocked=%d/%d Attempts=%d",
			camp.HoldBlocked, wantHeldAttempts, camp.HeldAttempts))

	// 阶段 5：最终台账对账。
	st := z.Stats()
	snap := z.Snapshot()
	heldN, releasedN, pendingN := 0, 0, 0
	for _, view := range snap {
		switch view.Status {
		case quarantine.StatusHeld:
			heldN++
		case quarantine.StatusReleased:
			releasedN++
		case quarantine.StatusPending:
			pendingN++
		}
	}
	rep.check(st.Held == 1200 && st.Released == 300 && st.Pending == 0 &&
		heldN == 1200 && releasedN == 300 && pendingN == 0 && len(snap) == 1500,
		fmt.Sprintf("最终对账：台账 HELD=%d RELEASED=%d PENDING=%d；快照计数 HELD=%d RELEASED=%d PENDING=%d",
			st.Held, st.Released, st.Pending, heldN, releasedN, pendingN),
		fmt.Sprintf("最终对账异常：stats=%+v snapshot(held=%d released=%d pending=%d)",
			st, heldN, releasedN, pendingN))

	// 阶段 6：判定延迟预算（0.02ms = 20000ns，聚合平均口径，300 万次）。
	lat := quarantine.MeasureShouldHold(items, latRounds)
	avgUS := lat.AvgNS / 1000
	avgMS := lat.AvgNS / 1e6
	rep.check(lat.HoldCheck == silentEmpty*latRounds && lat.WithinLatencyBudget(),
		fmt.Sprintf("判定延迟：avg=%.3f ns/次（%.6f µs/次 = %.9f ms/次）；预算 20000 ns = 20 µs = 0.02 ms；"+
			"样本 min=%d ns max=%d ns；校验和 HoldCheck=%d",
			lat.AvgNS, avgUS, avgMS, lat.MinNS, lat.MaxNS, lat.HoldCheck),
		fmt.Sprintf("判定延迟超预算或校验失败：avg=%.2f ns HoldCheck=%d", lat.AvgNS, lat.HoldCheck))

	// 阶段 7：常驻内存预算（16MiB，场景后两轮 GC 读 VmRSS）。
	runtime.GC()
	runtime.GC()
	rss, ok := quarantine.ResidentMemoryBytes()
	if !ok {
		rep.fail("无法读取 VmRSS（非 Linux？），内存预算无法验证")
	} else {
		hwm, _ := quarantine.PeakResidentMemoryBytes()
		rep.check(rss <= quarantine.MemoryBudgetBytes,
			fmt.Sprintf("常驻内存：VmRSS=%.2f MiB，VmHWM=%.2f MiB（预算 16 MiB）",
				float64(rss)/(1<<20), float64(hwm)/(1<<20)),
			fmt.Sprintf("常驻内存超限：VmRSS=%.2f MiB > 16 MiB", float64(rss)/(1<<20)))
	}

	// 汇总。
	fmt.Printf("--------------------------------------------------\n")
	if rep.fails == 0 {
		fmt.Printf("验收结论：全部通过（ACCEPTANCE PASS），PASS=%d FAIL=0\n", rep.passes)
		os.Exit(0)
	}
	fmt.Printf("验收结论：存在 %d 项失败（ACCEPTANCE FAIL），PASS=%d\n", rep.fails, rep.passes)
	os.Exit(1)
}
