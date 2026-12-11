package quarantine

import (
	"runtime"
	"testing"
)

// TestMemoryBudgetRSS 在完整 1500 对象场景后读取测试进程 VmRSS，
// 断言常驻内存不超过 16 MiB。
//
// 说明：-race 构建下竞态检测器自身会占用数百 MiB 常驻内存，因此该硬门槛
// 只在普通验收运行（make accept / go test，raceBuild=false）中生效；
// race 模式下仅记录数值，并发正确性由 TestTicketAcceptance 在
// `go test -race` 下独立保证。
func TestMemoryBudgetRSS(t *testing.T) {
	items := ticketDataset()
	z := NewZone()
	if rep := z.Ingest(items); rep.Held != ticketSilentEmpty || rep.Pending != ticketHandledOK {
		t.Fatalf("内存用例入库异常：%+v", rep)
	}

	// 再跑一轮中等规模并发演练，使内存水位接近验收负载而非空进程。
	goodIDs := goodIDsOf(ticketSilentEmpty+1, ticketHandledOK)
	heldIDs := heldIDsOf(ticketSilentEmpty)
	camp := RunReleaseCampaign(z, goodIDs, heldIDs, 4, 4)
	if camp.Violations != 0 || camp.Released != int64(ticketHandledOK) {
		t.Fatalf("内存用例并发演练异常：violations=%d released=%d", camp.Violations, camp.Released)
	}

	// 两轮 GC 让可回收堆页归还/可回收，读数反映稳定常驻水位。
	runtime.GC()
	runtime.GC()

	rss, ok := ResidentMemoryBytes()
	if !ok {
		t.Skip("当前平台无法读取 /proc/self/status 的 VmRSS（仅 Linux 验收）")
	}
	hwm, _ := PeakResidentMemoryBytes()
	t.Logf("常驻内存：VmRSS=%.2f MiB，VmHWM=%.2f MiB，预算 %.0f MiB（race 构建=%v）",
		float64(rss)/(1<<20), float64(hwm)/(1<<20), float64(MemoryBudgetBytes)/(1<<20), raceBuild)

	if raceBuild {
		t.Log("race 构建：跳过 16MiB RSS 硬门槛（竞态运行时内存开销不属于业务常驻）")
		return
	}
	if rss > MemoryBudgetBytes {
		t.Fatalf("VmRSS=%d 字节（%.2f MiB）超过 16MiB 预算", rss, float64(rss)/(1<<20))
	}
}
