// Command entropyaudit 是熵池水位工单（任务 29009）的确定性验收回放。
//
// 它把事故现场——启动熵池仅 32 位却被判充足、密钥生成被推迟 90 秒、
// 期间 300 个连接握手失败——压缩到毫秒级真实并发回放：
// 300 个握手在 128 位阈值的水位闸门上阻塞，熵注入按 32/32/32
// 回升，末步恰好压到阈值边界后全部放行，并实测判定耗时与常驻内存。
//
// 任何一条验收不满足都以非零退出码结束，可供 Makefile、平台验证
// 脚本或评审直接复跑：
//
//	go run ./cmd/entropyaudit
//	make accept
package main

import (
	"fmt"
	"os"
	"time"

	"gosec/internal/entropy"
)

type reporter struct {
	failed int
}

func (r *reporter) check(name string, ok bool, detail string) {
	mark := "PASS"
	if !ok {
		mark = "FAIL"
		r.failed++
	}
	if detail != "" {
		fmt.Printf("[%s] %s —— %s\n", mark, name, detail)
	} else {
		fmt.Printf("[%s] %s\n", mark, name)
	}
}

func main() {
	os.Exit(run())
}

func run() int {
	r := &reporter{}
	fmt.Println("=== gosec entropy 熵池水位准入验收回放（工单 29009）===")
	fmt.Printf("口径：事故启动水位=%d 位；充足阈值 LowMark=%d 位（骨架约定 128）；"+
		"并发握手=%d；注入序列=%v（末步 %d+Σ%d 恰好等于阈值）\n",
		entropy.TicketInitialBits, entropy.TicketLowMark, entropy.TicketConnections,
		[]int{entropy.TicketFillStep, entropy.TicketFillStep, entropy.TicketFillStep},
		entropy.TicketInitialBits, entropy.TicketFillStep*3)
	fmt.Println("故障复现要点：旧判定把 32 位水位视为充足 → 密钥生成推迟 90s → 300 握手失败；" +
		"本回放要求低水位阻塞等待、越线即放行、失败为 0。")
	fmt.Println("----------------------------------------------------------------")

	rep := entropy.RunScenario(nil, entropy.DefaultScenarioOptions())

	for _, chk := range rep.Checks {
		r.check(chk.Name, chk.OK, chk.Detail)
	}

	fmt.Println("----------------------------------------------------------------")
	fmt.Println("实测证据：")
	if rep.Succeeded > 0 {
		avg := rep.SumWait / time.Duration(rep.Succeeded)
		fmt.Printf("  握手等待时长：min=%s avg=%s max=%s（全部为真实阻塞，非轮询）\n",
			rep.MinWait, avg, rep.MaxWait)
	}
	fmt.Printf("  判定耗时分布：逐次均值=%.2f ns（n=%d，含计时开销偏保守） 整批均值=%.2f ns/op（%d 次）  P50=%s  P99=%s  Max=%s  预算=%s（0.01ms）\n",
		float64(rep.Latency.Mean)/float64(time.Nanosecond), rep.Latency.SampleN,
		float64(rep.Latency.BulkMean)/float64(time.Nanosecond), rep.Latency.BulkOps,
		rep.Latency.P50, rep.Latency.P99, rep.Latency.Max, rep.Latency.Budget)
	fmt.Printf("  进程内存：VmRSS=%.2f MiB  VmHWM=%.2f MiB  预算=8 MiB\n",
		float64(rep.RSSBytes)/(1024*1024), float64(rep.HWMBytes)/(1024*1024))
	c := rep.Consistency
	fmt.Printf("  并发一致性：%d 个屏障读者在水位=%d 平台读数全等=%v、充足判定一致=%v；"+
		"%d 个并发读者×%d 次采样序列单调=%v、取值合法=%v\n",
		c.Readers, c.PlateauValue, c.PlateauAllEqual, c.PlateauAllSufficient,
		c.ConcurrentReaders, c.ConcurrentSamples, c.SequencesMonotonic, c.AllValuesValid)
	b := rep.Boundary
	fmt.Printf("  边界探测：mark=%d 下 mark-1 充足=%v / 等值充足=%v / mark+1 充足=%v；"+
		"等值 Wait=%s；%d 次重复稳定=%v；低水位阻塞符合预期=%v（阻塞 %s）\n",
		b.Mark, b.BelowSufficient, b.AtSufficient, b.AboveSufficient,
		b.WaitAtEquality, b.RepeatIterations, b.RepeatStable,
		b.BelowBlocksAsNeed, b.BelowBlocksFor)
	fmt.Printf("  场景 Wall=%s（事故推迟为 90s）；越线时刻=%v；最终水位=%d\n",
		rep.Wall, rep.CrossedAt, rep.FinalBits)
	if len(rep.Failures) > 0 {
		fmt.Printf("  失败明细（前 10 条）：\n")
		for i, f := range rep.Failures {
			if i >= 10 {
				fmt.Printf("  ……其余 %d 条省略\n", len(rep.Failures)-10)
				break
			}
			fmt.Printf("  - %s\n", f)
		}
	}
	fmt.Println("----------------------------------------------------------------")

	if r.failed == 0 && rep.OK {
		fmt.Println("验收结论：全部通过（ACCEPTANCE PASS）")
		return 0
	}
	fmt.Printf("验收结论：%d 项未通过（ACCEPTANCE FAIL）\n", r.failed)
	return 1
}
