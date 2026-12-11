package quarantine

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// CampaignReport 是“并发放行 + 并发观测”演练的对账结果。
type CampaignReport struct {
	Workers       int      // 放行协程数
	Rounds        int      // 每个协程对每个 ID 的轮数
	GoodCount     int      // 手续完备、可放行的对象数
	HeldCount     int      // 静默空原因、必须隔离的对象数
	GoodAttempts  int64    // 对可放行人口的 Release 调用总数
	HeldAttempts  int64    // 对隔离人口的 Release 调用总数（全部带 approved=true 的对抗调用）
	Released      int64    // 结论为 OutcomeReleased 的次数（应恰为 GoodCount）
	Duplicate     int64    // 结论为 OutcomeDuplicate 的次数
	HoldBlocked   int64    // 结论为 OutcomeHoldBlocked 的次数（应恰为 HeldAttempts）
	OtherOutcomes int64    // 其他结论（必须为 0）
	Observations  int64    // Status 观测次数
	Snapshots     int64    // Snapshot 全量一致性快照次数
	Violations    int64    // 观测到的状态一致性违反次数（必须为 0）
	Samples       []string // 前若干条违反样例，便于定位
}

// observerInterval 控制观测协程的采样节奏：既保证观测与放行风暴长时间并发，
// 又避免在 -race 构建下因紧循环产生数百万次插桩调用。
const observerInterval = 10 * time.Microsecond

// observerCount 是与放行协程并发的观测协程数。
const observerCount = 4

// snapshotEvery 是每个观测协程每多少次 Status 观测做一次全量快照。
const snapshotEvery = 64

// RunReleaseCampaign 执行题面口径的并发演练，验收测试与 cmd/quarantineverify
// 共用同一套逻辑，保证“测试里过的”和“回放里跑的”是同一条代码路径。
//
// 演练内容：
//   - workers 个放行协程在同一屏障后启动，每轮对全部 goodIDs 调用
//     Release(id, true)：合法人口每个 ID 恰好成功一次，其余调用得到
//     OutcomeDuplicate（验证 exactly-once 与重复放行幂等）；
//   - 同一批协程对全部 heldIDs 调用 Release(id, true)：即使批准位为真，
//     全部必须得到 OutcomeHoldBlocked（验证误放回为 0）；
//   - observer 协程以固定节奏并发调用 Status/Snapshot，逐条校验不变量：
//     静默空原因对象永远 StatusHeld；合规对象只在 Pending→Released 间单调迁移；
//     任一快照中规则判定与状态必须一致。
func RunReleaseCampaign(z *Zone, goodIDs, heldIDs []int, workers, rounds int) CampaignReport {
	if workers <= 0 {
		workers = 1
	}
	if rounds <= 0 {
		rounds = 1
	}
	rep := CampaignReport{
		Workers:   workers,
		Rounds:    rounds,
		GoodCount: len(goodIDs),
		HeldCount: len(heldIDs),
	}

	var (
		released     atomic.Int64
		duplicate    atomic.Int64
		blocked      atomic.Int64
		other        atomic.Int64
		goodAttempts atomic.Int64
		heldAttempts atomic.Int64
		observations atomic.Int64
		snapshots    atomic.Int64
		violations   atomic.Int64
		obsSeq       atomic.Int64
		sampleMu     sync.Mutex
		samples      []string
	)
	addViolation := func(format string, args ...any) {
		violations.Add(1)
		sampleMu.Lock()
		if len(samples) < 8 {
			samples = append(samples, fmt.Sprintf(format, args...))
		}
		sampleMu.Unlock()
	}

	totalIDs := len(goodIDs) + len(heldIDs)
	stop := make(chan struct{})
	var obsWg sync.WaitGroup

	// 观测协程：与放行协程并发，按节奏读取状态并校验一致性，直到演练结束。
	for o := 0; o < observerCount; o++ {
		obsWg.Add(1)
		go func() {
			defer obsWg.Done()
			ticker := time.NewTicker(observerInterval)
			defer ticker.Stop()
			localN := 0
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
				}
				if totalIDs == 0 {
					return
				}
				k := int(obsSeq.Add(1)-1) % totalIDs
				var id int
				isHeld := k < len(heldIDs)
				if isHeld {
					id = heldIDs[k]
				} else {
					id = goodIDs[k-len(heldIDs)]
				}

				st, ok := z.Status(id)
				observations.Add(1)
				localN++
				if !ok {
					addViolation("观测到台账中不存在的 ID=%d", id)
					continue
				}
				if isHeld && st != StatusHeld {
					addViolation("隔离对象 ID=%d 被观测到状态 %s（应为 HELD）", id, st)
				}
				if !isHeld && st != StatusPending && st != StatusReleased {
					addViolation("合规对象 ID=%d 出现非法状态 %s", id, st)
				}

				if localN%snapshotEvery == 0 {
					snap := z.Snapshot()
					snapshots.Add(1)
					for _, v := range snap {
						if v.Silent && v.Reason == "" {
							if v.Status != StatusHeld {
								addViolation("快照中静默空原因对象 ID=%d 状态=%s（应为 HELD）", v.ID, v.Status)
							}
						} else if v.Status == StatusHeld {
							addViolation("快照中合规对象 ID=%d（silent=%v reason=%q）被误置 HELD",
								v.ID, v.Silent, v.Reason)
						}
					}
				}
			}
		}()
	}

	// 放行协程在屏障后同时启动，制造对同一 ID 的真实竞争。
	start := make(chan struct{})
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for r := 0; r < rounds; r++ {
				for _, id := range goodIDs {
					goodAttempts.Add(1)
					res, _ := z.Release(id, true)
					switch res.Outcome {
					case OutcomeReleased:
						released.Add(1)
					case OutcomeDuplicate:
						duplicate.Add(1)
					default:
						other.Add(1)
					}
				}
				for _, id := range heldIDs {
					heldAttempts.Add(1)
					res, _ := z.Release(id, true)
					if res.Outcome == OutcomeHoldBlocked {
						blocked.Add(1)
					} else {
						other.Add(1)
					}
				}
			}
		}()
	}
	close(start)

	wg.Wait()
	close(stop)
	obsWg.Wait()

	rep.GoodAttempts = goodAttempts.Load()
	rep.HeldAttempts = heldAttempts.Load()
	rep.Released = released.Load()
	rep.Duplicate = duplicate.Load()
	rep.HoldBlocked = blocked.Load()
	rep.OtherOutcomes = other.Load()
	rep.Observations = observations.Load()
	rep.Snapshots = snapshots.Load()
	rep.Violations = violations.Load()
	sampleMu.Lock()
	rep.Samples = append([]string(nil), samples...)
	sampleMu.Unlock()
	return rep
}
