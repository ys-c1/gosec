package keyring

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 题面给出的事故数字与验收阈值。
const (
	acceptanceHistoryRecords = 300  // 历史上无法解开的档案份数
	acceptanceExpiredUses    = 1200 // 密钥到期后仍被使用的次数
	acceptanceWorkers        = 16
	acceptanceRounds         = 40
)

// TestTicketAcceptance 逐条复现工单的验收口径：
//  1. 到期即不可用——到期时刻起 1200 次加密尝试全部被拒，计数吻合；
//  2. 轮换按寿命触发——2 年寿命在 90%（657 天）边界精确触发，边界等值不退化、幂等；
//  3. 解密失败为 0——300 份 v1 历史档案在轮换、v1 过期之后全部原样解开；
//  4. 常驻内存 16MB 以内——场景结束后读 VmRSS 断言；
//  5. 并发加解密观测到的密钥版本一致——每轮加密返回版本与解密版本、明文逐一相等。
//
// 全程使用 ManualClock 与确定性密钥源，不依赖真实等待或随机结果，可重复。
func TestTicketAcceptance(t *testing.T) {
	t0 := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	policy := DefaultPolicy() // 寿命 2 年，剩余 10%（657 天）时轮换
	if policy.RotateAge != 657*24*time.Hour {
		t.Fatalf("验收策略阈值异常：%s", policy.RotateAge)
	}

	// ---------- 场景一：300 份历史数据封存于 v1，随后正常轮换 ----------
	clk := NewManualClock(t0)
	ring, err := NewManager(policy, WithClock(clk), WithKeySource(DeterministicKeySource("ticket-ring")))
	if err != nil {
		t.Fatalf("创建密钥环失败：%v", err)
	}

	envelopes := make([][]byte, acceptanceHistoryRecords)
	originals := make([][]byte, acceptanceHistoryRecords)
	for i := 0; i < acceptanceHistoryRecords; i++ {
		clk.Advance(24 * time.Hour) // 档案在 v1 寿命的前 300 天内陆续写入
		msg := []byte(fmt.Sprintf("历史档案-%03d-合同与托管记录-内容校验位%06d", i, i*7919))
		originals[i] = msg
		sealed, eerr := ring.Encrypt(msg)
		if eerr != nil {
			t.Fatalf("历史档案 %d 加密失败：%v", i, eerr)
		}
		if sealed.Version != 1 {
			t.Fatalf("历史档案 %d 未由 v1 封存：version=%d", i, sealed.Version)
		}
		envelopes[i] = sealed.Data
	}
	t.Logf("[1/5] 已封存 %d 份历史档案，全部绑定 v1", acceptanceHistoryRecords)

	// ---------- 场景二：寿命恰好在阈值边界，轮换必须触发且只触发一次 ----------
	threshold := policy.RotateAge
	if policy.RotationDue(threshold - time.Nanosecond) {
		t.Fatal("阈值前一纳秒被误判到龄（边界左移）")
	}
	if !policy.RotationDue(threshold) {
		t.Fatal("寿命恰好等于阈值时未触发（边界退化）")
	}
	clk.Set(t0.Add(threshold)) // 精确落在 657 天边界
	v2, did, rerr := ring.RotateIfDue()
	if rerr != nil || !did || v2 == nil || v2.Version != 2 {
		t.Fatalf("边界轮换失败：v2=%+v did=%v err=%v", v2, did, rerr)
	}
	if _, didAgain, err := ring.RotateIfDue(); err != nil || didAgain {
		t.Fatalf("边界轮换不幂等：did=%v err=%v", didAgain, err)
	}
	t.Logf("[2/5] 寿命到达阈值 %s（2 年的 90%%）边界即轮换 v1→v2，重复检查不产生新版本", threshold)

	// 再推进一个完整阈值周期，轮换出 v3；此时时钟已远超 v1 的两年到期点。
	clk.Set(v2.RotateAt)
	v3, did, err := ring.RotateIfDue()
	if err != nil || !did || v3.Version != 3 {
		t.Fatalf("第二次寿命轮换失败：v3=%+v did=%v err=%v", v3, did, err)
	}
	clk.Advance(24 * time.Hour)
	if versions := ring.Versions(); len(versions) != 3 || versions[0] != 1 || versions[2] != 3 {
		t.Fatalf("版本列表应保留 v1/v2/v3（升序），实际 %v", versions)
	}

	// ---------- 场景三：v1 已过期且退役，300 份历史仍要全部可解 ----------
	decryptFailures := 0
	wrongVersion := 0
	plainMismatch := 0
	for i, env := range envelopes {
		pt, ver, _, derr := ring.Decrypt(env)
		if derr != nil {
			decryptFailures++
			t.Errorf("历史档案 %03d 解密失败：%v", i, derr)
			continue
		}
		if ver != 1 {
			wrongVersion++
		}
		if !bytes.Equal(pt, originals[i]) {
			plainMismatch++
		}
	}
	st := ring.Stats()
	if decryptFailures != 0 || st.DecryptFailed != 0 {
		t.Fatalf("验收不通过：解密失败 %d 份（统计 %d）", decryptFailures, st.DecryptFailed)
	}
	if wrongVersion != 0 {
		t.Fatalf("有 %d 份历史档案不是由 v1 版本解开", wrongVersion)
	}
	if plainMismatch != 0 {
		t.Fatalf("有 %d 份档案明文不一致", plainMismatch)
	}
	if st.RetainedVersions != 3 {
		t.Fatalf("应保留 v1/v2/v3 三个版本，实际 %d", st.RetainedVersions)
	}
	t.Logf("[3/5] %d 份历史档案在 v1 到期、两次轮换后解密失败=0，版本均为 v1，明文全部一致", acceptanceHistoryRecords)

	// ---------- 场景四：到期后仍尝试使用旧密钥 1200 次，必须全部被拒 ----------
	expClock := NewManualClock(t0)
	expRing, err := NewManager(policy, WithClock(expClock), WithKeySource(DeterministicKeySource("ticket-expired")))
	if err != nil {
		t.Fatalf("创建到期场景密钥环失败：%v", err)
	}
	// 调度器未及时轮换（事故现场）：current 仍是 v1，时钟越过两年寿命终点 1 秒。
	expClock.Set(t0.Add(TwoYears + time.Second))
	if !policy.ExpiredAt(TwoYears) {
		t.Fatal("两年整边界应判到期")
	}
	rejected := 0
	nonExpiredErr := 0
	for i := 0; i < acceptanceExpiredUses; i++ {
		_, eerr := expRing.Encrypt([]byte("expired-key-use"))
		switch {
		case errors.Is(eerr, ErrKeyExpired):
			rejected++
		case eerr == nil:
			t.Fatalf("第 %d 次到期使用竟加密成功（到期即不可用被破坏）", i+1)
		default:
			nonExpiredErr++
			t.Errorf("第 %d 次返回非预期错误：%v", i+1, eerr)
		}
	}
	es := expRing.Stats()
	if rejected != acceptanceExpiredUses || es.ExpiredRejects != acceptanceExpiredUses {
		t.Fatalf("到期拒绝次数不符：循环拒绝=%d 计数=%d（要求 %d）", rejected, es.ExpiredRejects, acceptanceExpiredUses)
	}
	if es.Encrypts != 0 {
		t.Fatalf("到期后的 %d 次尝试中竟有 %d 次成功加密", acceptanceExpiredUses, es.Encrypts)
	}
	if expRing.CurrentVersion() != 1 {
		t.Fatal("拒绝路径不得切换当前版本")
	}
	// 补救：按寿命流程轮换后，加密立即恢复，新版本可正常工作。
	recovery, rerr := expRing.Rotate()
	if rerr != nil || recovery.Version != 2 {
		t.Fatalf("到期后轮换补救失败：%+v err=%v", recovery, rerr)
	}
	recSealed, rerr := expRing.Encrypt([]byte("recovery-after-rotation"))
	if rerr != nil || recSealed.Version != 2 {
		t.Fatalf("轮换后应能用 v2 加密：%+v err=%v", recSealed, rerr)
	}
	t.Logf("[4/5] 到期后 %d 次使用全部返回 ErrKeyExpired（计数 %d），零成功；轮换到 v2 后恢复",
		acceptanceExpiredUses, es.ExpiredRejects)

	// ---------- 场景五：并发加解密，版本观测逐轮一致 ----------
	var wg sync.WaitGroup
	var encFail, decFail, versionMismatch atomic.Int64
	var pairs atomic.Int64
	start := make(chan struct{})
	conc, cerr := NewManager(DefaultPolicy()) // 真实时钟；轮换由本场景并发驱动
	if cerr != nil {
		t.Fatal(cerr)
	}
	for r := 0; r < 2; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 8; i++ {
				if _, e := conc.Rotate(); e != nil {
					encFail.Add(1)
				}
				time.Sleep(time.Millisecond)
			}
		}()
	}
	for w := 0; w < acceptanceWorkers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			for i := 0; i < acceptanceRounds; i++ {
				msg := []byte(fmt.Sprintf("conc-%d-%d", id, i))
				sealed, eerr := conc.Encrypt(msg)
				if eerr != nil {
					encFail.Add(1)
					continue
				}
				pt, ver, _, derr := conc.Decrypt(sealed.Data)
				if derr != nil {
					decFail.Add(1)
					continue
				}
				if ver != sealed.Version || !bytes.Equal(pt, msg) {
					versionMismatch.Add(1)
				} else {
					pairs.Add(1)
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()
	if encFail.Load() != 0 || decFail.Load() != 0 || versionMismatch.Load() != 0 {
		t.Fatalf("并发验收失败：encFail=%d decFail=%d mismatch=%d", encFail.Load(), decFail.Load(), versionMismatch.Load())
	}
	if want := int64(acceptanceWorkers * acceptanceRounds); pairs.Load() != want {
		t.Fatalf("并发配对 %d，应为 %d", pairs.Load(), want)
	}
	t.Logf("[5/5] %d 个并发轮次（%d worker × %d 轮，期间 16 次轮换）加密版本=信封版本=解密版本，零不一致",
		pairs.Load(), acceptanceWorkers, acceptanceRounds)

	// ---------- 内存预算：常驻 RSS ≤ 16 MiB ----------
	runtime.GC()
	debug.FreeOSMemory()
	if rss, ok := ResidentMemoryBytes(); ok {
		hwm, _ := PeakResidentMemoryBytes()
		t.Logf("内存：VmRSS=%.2f MiB，VmHWM=%.2f MiB，预算 %.0f MiB（race 构建=%v）",
			float64(rss)/1024/1024, float64(hwm)/1024/1024,
			float64(MemoryBudgetBytes)/1024/1024, raceBuild)
		if !raceBuild && rss > MemoryBudgetBytes {
			t.Fatalf("常驻内存 %.2f MiB 超过 16 MiB 预算", float64(rss)/1024/1024)
		}
	} else {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		t.Logf("内存：/proc 不可用，MemStats.Sys=%.2f MiB", float64(ms.Sys)/1024/1024)
		if !raceBuild && ms.Sys > MemoryBudgetBytes {
			t.Fatalf("Sys 内存 %.2f MiB 超过 16 MiB 预算", float64(ms.Sys)/1024/1024)
		}
	}
}

// TestMemoryBudgetStandalone 单独再跑一次轻量场景并报告 RSS，
// 供 `go test -v` 输出中直接看到内存口径。
func TestMemoryBudgetReport(t *testing.T) {
	m, err := NewManager(DefaultPolicy(), WithKeySource(DeterministicKeySource("mem")))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300; i++ {
		s, err := m.Encrypt(make([]byte, 128))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := m.Decrypt(s.Data); err != nil {
			t.Fatal(err)
		}
	}
	runtime.GC()
	debug.FreeOSMemory()
	rss, ok := ResidentMemoryBytes()
	if !ok {
		t.Skip("非 Linux 环境无法读取 VmRSS")
	}
	t.Logf("300 次加解密后 VmRSS=%.2f MiB（上限 16 MiB），保留版本=%d",
		float64(rss)/1024/1024, m.RetainedCount())
	if !raceBuild && rss > MemoryBudgetBytes {
		t.Fatalf("VmRSS %.2f MiB 超出预算", float64(rss)/1024/1024)
	}
}
