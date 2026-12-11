// Command keyaudit 是密钥到期/轮换工单的确定性验收回放。
//
// 它用手工时钟把“两年寿命、657 天阈值边界、300 份历史档案、1200 次到期使用”
// 压缩到瞬间跑完，并实测进程常驻内存。任何一条验收不满足都以非零退出码结束，
// 可供 Makefile、平台验证脚本或评审直接执行：
//
//	go run ./cmd/keyaudit
//	make accept
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"gosec/internal/keyring"
)

const (
	historyRecords = 300
	expiredUses    = 1200
)

type checkResult struct {
	name   string
	ok     bool
	detail string
}

type reporter struct {
	results []checkResult
}

func (r *reporter) check(name string, ok bool, detail string) {
	r.results = append(r.results, checkResult{name: name, ok: ok, detail: detail})
	mark := "PASS"
	if !ok {
		mark = "FAIL"
	}
	if detail != "" {
		fmt.Printf("[%s] %s —— %s\n", mark, name, detail)
	} else {
		fmt.Printf("[%s] %s\n", mark, name)
	}
}

func (r *reporter) failed() int {
	n := 0
	for _, c := range r.results {
		if !c.ok {
			n++
		}
	}
	return n
}

func main() {
	os.Exit(run())
}

func run() int {
	r := &reporter{}
	fmt.Println("=== gosec keyring 密钥生命周期验收回放 ===")
	fmt.Printf("时间口径：2 年 = %s；轮换阈值 = 寿命 90%%（剩余 10%%）\n", keyring.TwoYears)

	t0 := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	policy := keyring.DefaultPolicy()
	if policy.RotateAge != 657*24*time.Hour {
		r.check("策略阈值为 657 天边界", false, fmt.Sprintf("实际 %s", policy.RotateAge))
		return finish(r)
	}
	r.check("轮换按寿命触发：阈值取 2 年的 90% = 657 天", true, policy.RotateAge.String())

	// ---- 阶段一：300 份历史档案由 v1 封存 ----
	clk := keyring.NewManualClock(t0)
	ring, err := keyring.NewManager(policy,
		keyring.WithClock(clk),
		keyring.WithKeySource(keyring.DeterministicKeySource("keyaudit-history")),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "创建密钥环失败：%v\n", err)
		return 2
	}

	envelopes := make([][]byte, historyRecords)
	originals := make([][]byte, historyRecords)
	v1Count := 0
	for i := 0; i < historyRecords; i++ {
		clk.Advance(24 * time.Hour)
		msg := []byte(fmt.Sprintf("历史档案-%03d-密文回放内容-%06d", i, i*104729))
		originals[i] = msg
		sealed, eerr := ring.Encrypt(msg)
		if eerr != nil {
			r.check(fmt.Sprintf("历史档案 %03d 加密", i), false, eerr.Error())
			return finish(r)
		}
		if sealed.Version == 1 {
			v1Count++
		}
		envelopes[i] = sealed.Data
	}
	r.check("300 份历史数据全部在 v1 寿命内由 v1 封存", v1Count == historyRecords,
		fmt.Sprintf("v1 封存 %d/%d", v1Count, historyRecords))

	// ---- 阶段二：阈值边界精确触发 + 幂等 ----
	boundaryBefore := policy.RotationDue(policy.RotateAge - time.Nanosecond)
	boundaryAt := policy.RotationDue(policy.RotateAge)
	r.check("寿命恰在阈值边界：前一纳秒不触发、等值触发", !boundaryBefore && boundaryAt,
		fmt.Sprintf("before=%v at=%v", boundaryBefore, boundaryAt))

	clk.Set(t0.Add(policy.RotateAge))
	v2, did, err := ring.RotateIfDue()
	r.check("边界时刻 RotateIfDue 生成 v2", err == nil && did && v2 != nil && v2.Version == 2,
		fmt.Sprintf("did=%v err=%v", did, err))

	_, didAgain, err := ring.RotateIfDue()
	statsAfterBoundary := ring.Stats()
	r.check("同一边界重复轮换幂等（不产生重复版本）",
		err == nil && !didAgain && ring.CurrentVersion() == 2 && statsAfterBoundary.Rotations == 1,
		fmt.Sprintf("didAgain=%v rotations=%d retained=%d", didAgain, statsAfterBoundary.Rotations, statsAfterBoundary.RetainedVersions))

	// v2 到自身阈值后轮换 v3，时钟越过 v1 到期点。
	clk.Set(v2.RotateAt)
	v3, did3, err := ring.RotateIfDue()
	r.check("v2 到达自身寿命阈值轮换 v3", err == nil && did3 && v3.Version == 3,
		fmt.Sprintf("did=%v err=%v", did3, err))
	clk.Advance(24 * time.Hour)

	// ---- 阶段三：300 份历史在 v1 过期+两次轮换后全部可解 ----
	decFail, wrongVer, mismatch := 0, 0, 0
	for i, env := range envelopes {
		pt, ver, _, derr := ring.Decrypt(env)
		if derr != nil {
			decFail++
			continue
		}
		if ver != 1 {
			wrongVer++
		}
		if !bytes.Equal(pt, originals[i]) {
			mismatch++
		}
	}
	st := ring.Stats()
	r.check("300 份历史数据解密失败为 0", decFail == 0 && st.DecryptFailed == 0,
		fmt.Sprintf("循环失败=%d 统计失败=%d", decFail, st.DecryptFailed))
	r.check("历史密文均按信封版本由 v1 解开（旧密钥保留）", wrongVer == 0,
		fmt.Sprintf("非 v1 解出=%d", wrongVer))
	r.check("300 份明文逐一一致", mismatch == 0, fmt.Sprintf("不一致=%d", mismatch))
	r.check("v1/v2/v3 三个版本全部保留", st.RetainedVersions == 3,
		fmt.Sprintf("retained=%d versions=%v", st.RetainedVersions, ring.Versions()))

	// ---- 阶段四：到期后 1200 次使用全部不可用 ----
	expClock := keyring.NewManualClock(t0)
	expRing, err := keyring.NewManager(policy,
		keyring.WithClock(expClock),
		keyring.WithKeySource(keyring.DeterministicKeySource("keyaudit-expired")),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "创建到期场景密钥环失败：%v\n", err)
		return 2
	}
	expClock.Set(t0.Add(keyring.TwoYears + time.Second))
	rejected := 0
	for i := 0; i < expiredUses; i++ {
		_, eerr := expRing.Encrypt([]byte("post-expiry-use"))
		if errors.Is(eerr, keyring.ErrKeyExpired) {
			rejected++
		} else if eerr == nil {
			r.check(fmt.Sprintf("第 %d 次到期使用被拒", i+1), false, "加密成功")
			return finish(r)
		}
	}
	es := expRing.Stats()
	r.check("到期即不可用：1200 次使用全部拒绝", rejected == expiredUses && es.ExpiredRejects == expiredUses,
		fmt.Sprintf("拒绝=%d 计数=%d", rejected, es.ExpiredRejects))
	r.check("到期后零成功加密、未新增版本", es.Encrypts == 0 && expRing.CurrentVersion() == 1,
		fmt.Sprintf("成功加密=%d current=%d", es.Encrypts, expRing.CurrentVersion()))

	recKey, err := expRing.Rotate()
	recSealed, err := expRing.Encrypt([]byte("recovery"))
	r.check("按寿命流程轮换后新密钥恢复加密", err == nil && recKey.Version == 2 && recSealed.Version == 2,
		fmt.Sprintf("rotateErr=%v", err))

	// ---- 阶段五：并发加解密版本一致 ----
	const workers, rounds, rotators, rotEach = 24, 50, 3, 8
	conc, err := keyring.NewManager(keyring.DefaultPolicy())
	if err != nil {
		fmt.Fprintf(os.Stderr, "创建并发密钥环失败：%v\n", err)
		return 2
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	var encErrN, decErrN, mismatchN, pairs atomic.Int64
	for i := 0; i < rotators; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < rotEach; j++ {
				if _, e := conc.Rotate(); e != nil {
					encErrN.Add(1)
				}
				time.Sleep(3 * time.Millisecond)
			}
		}()
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			for i := 0; i < rounds; i++ {
				msg := []byte(fmt.Sprintf("conc-%d-%d", id, i))
				sealed, eerr := conc.Encrypt(msg)
				if eerr != nil {
					encErrN.Add(1)
					continue
				}
				pt, ver, _, derr := conc.Decrypt(sealed.Data)
				if derr != nil {
					decErrN.Add(1)
					continue
				}
				if ver != sealed.Version || !bytes.Equal(pt, msg) {
					mismatchN.Add(1)
				} else {
					pairs.Add(1)
				}
				time.Sleep(time.Millisecond)
			}
		}(w)
	}
	close(start)
	wg.Wait()
	concStats := conc.Stats()
	wantPairs := int64(workers * rounds)
	r.check("并发加解密零错误", encErrN.Load() == 0 && decErrN.Load() == 0,
		fmt.Sprintf("encErr=%d decErr=%d", encErrN.Load(), decErrN.Load()))
	r.check("并发观测：加密版本=信封版本=解密版本，明文一致",
		mismatchN.Load() == 0 && pairs.Load() == wantPairs && concStats.DecryptFailed == 0,
		fmt.Sprintf("配对=%d/%d 不一致=%d 解密失败=%d 保留版本=%d",
			pairs.Load(), wantPairs, mismatchN.Load(), concStats.DecryptFailed, concStats.RetainedVersions))

	// ---- 阶段六：常驻内存预算 ----
	runtime.GC()
	debug.FreeOSMemory()
	rss, rssOK := keyring.ResidentMemoryBytes()
	hwm, hwmOK := keyring.PeakResidentMemoryBytes()
	if rssOK {
		r.check("常驻内存 VmRSS ≤ 16 MiB", rss <= keyring.MemoryBudgetBytes,
			fmt.Sprintf("RSS=%.2f MiB，峰值 HWM=%.2f MiB，预算=16 MiB",
				float64(rss)/1024/1024, hwmToMiB(hwm, hwmOK)))
	} else {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		r.check("常驻内存 MemStats.Sys ≤ 16 MiB（/proc 不可用回退口径）", ms.Sys <= keyring.MemoryBudgetBytes,
			fmt.Sprintf("Sys=%.2f MiB", float64(ms.Sys)/1024/1024))
	}

	return finish(r)
}

func hwmToMiB(hwm uint64, ok bool) float64 {
	if !ok {
		return 0
	}
	return float64(hwm) / 1024 / 1024
}

func finish(r *reporter) int {
	failed := r.failed()
	fmt.Println("----------------------------------------------------------------")
	if failed == 0 {
		fmt.Println("验收结论：全部通过（ACCEPTANCE PASS）")
		return 0
	}
	fmt.Printf("验收结论：%d 项未通过（ACCEPTANCE FAIL）\n", failed)
	return 1
}
