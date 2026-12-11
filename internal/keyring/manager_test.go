package keyring

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPolicyBoundaryExactThreshold(t *testing.T) {
	p := Policy{Lifetime: 100 * time.Second, RotateAge: 90 * time.Second}
	before := 90*time.Second - time.Nanosecond
	cases := []struct {
		name       string
		age        time.Duration
		wantDue    bool
		wantExpire bool
	}{
		{"阈值前一纳秒", before, false, false},
		{"恰好阈值", 90 * time.Second, true, false},
		{"阈值后一纳秒", 90*time.Second + time.Nanosecond, true, false},
		{"寿命内但过阈值", 99 * time.Second, true, false},
		{"恰好到期", 100 * time.Second, true, true},
		{"到期之后", 101 * time.Second, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := p.RotationDue(c.age); got != c.wantDue {
				t.Fatalf("RotationDue(%s)=%v， want %v", c.age, got, c.wantDue)
			}
			if got := p.ExpiredAt(c.age); got != c.wantExpire {
				t.Fatalf("ExpiredAt(%s)=%v， want %v", c.age, got, c.wantExpire)
			}
		})
	}

	dp := DefaultPolicy()
	if dp.Lifetime != TwoYears || TwoYears != 2*365*24*time.Hour {
		t.Fatalf("两年常量不对：Lifetime=%s TwoYears=%s", dp.Lifetime, TwoYears)
	}
	if want := 657 * 24 * time.Hour; dp.RotateAge != want {
		t.Fatalf("90%% 寿命阈值应为 %s（657 天），实际 %s", want, dp.RotateAge)
	}
	if dp.RotationDue(657*24*time.Hour - time.Nanosecond) {
		t.Fatal("阈值前一纳秒不应触发轮换")
	}
	if !dp.RotationDue(657 * 24 * time.Hour) {
		t.Fatal("寿命恰好在阈值边界上必须触发轮换")
	}
	if dp.ExpiredAt(TwoYears - time.Nanosecond) {
		t.Fatal("到期前一纳秒不应判过期")
	}
	if !dp.ExpiredAt(TwoYears) {
		t.Fatal("寿命恰好在到期边界必须判过期（到期即不可用）")
	}

	// 旧版整数谓词的边界口径同样是含等号，不能在改造中退化。
	if !NeedRotate(Key{Expire: 100}, 90, 10) {
		t.Fatal("剩余恰好 10%（left=10）应判轮换：边界含等号")
	}
	if NeedRotate(Key{Expire: 100}, 89, 10) {
		t.Fatal("剩余 11% 不应轮换")
	}
	if !Expired(Key{Expire: 100}, 100) {
		t.Fatal("now==Expire 应判过期")
	}
	if Expired(Key{Expire: 100}, 99) {
		t.Fatal("now<Expire 不应判过期")
	}
}

func TestManagerRotationFiresOnceAtBoundary(t *testing.T) {
	t0 := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := NewManualClock(t0)
	p := Policy{Lifetime: 100 * time.Hour, RotateAge: 10 * time.Hour}
	m, err := NewManager(p, WithClock(clk), WithKeySource(DeterministicKeySource("boundary")))
	if err != nil {
		t.Fatal(err)
	}

	clk.Set(t0.Add(10*time.Hour - time.Nanosecond))
	k, did, err := m.RotateIfDue()
	if err != nil || did || k != nil {
		t.Fatalf("阈值前不应轮换：k=%v did=%v err=%v", k, did, err)
	}
	if m.CurrentVersion() != 1 || m.RetainedCount() != 1 {
		t.Fatalf("轮换前状态异常 current=%d retained=%d", m.CurrentVersion(), m.RetainedCount())
	}

	clk.Set(t0.Add(10 * time.Hour)) // 恰好边界
	k, did, err = m.RotateIfDue()
	if err != nil || !did || k == nil || k.Version != 2 {
		t.Fatalf("边界时刻应轮换出 v2：k=%+v did=%v err=%v", k, did, err)
	}
	if got := m.CurrentVersion(); got != 2 {
		t.Fatalf("当前版本应为 2，实际 %d", got)
	}

	// 同一时刻重复检查：新当前版本的阈值在未来，不得再生成版本。
	if _, didAgain, err := m.RotateIfDue(); err != nil || didAgain {
		t.Fatalf("边界轮换必须幂等：did=%v err=%v", didAgain, err)
	}
	if m.RetainedCount() != 2 || m.Stats().Rotations != 1 {
		t.Fatalf("重复触发产生了多余版本：retained=%d rotations=%d", m.RetainedCount(), m.Stats().Rotations)
	}
	cur := m.CurrentKey()
	if cur.RotationDue(t0.Add(10 * time.Hour)) {
		t.Fatal("v2 在其创建时刻不应已到自身轮换阈值")
	}
	if !cur.RotationDue(t0.Add(20 * time.Hour)) {
		t.Fatal("v2 到达自身阈值 t0+20h 时应判到龄")
	}
}

func TestExpiredCurrentKeyIsRejectedAtUse(t *testing.T) {
	t0 := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := NewManualClock(t0)
	m, err := NewManager(
		Policy{Lifetime: time.Hour, RotateAge: 30 * time.Minute},
		WithClock(clk),
		WithKeySource(DeterministicKeySource("expiry")),
	)
	if err != nil {
		t.Fatal(err)
	}

	// 到期前一纳秒仍可加密。
	clk.Set(t0.Add(time.Hour - time.Nanosecond))
	s, err := m.Encrypt([]byte("within-life"))
	if err != nil || s.Version != 1 {
		t.Fatalf("寿命内加密应成功：s=%+v err=%v", s, err)
	}

	// 恰好到期：主加密路径必须失败关闭，而不是继续用过期密钥。
	clk.Set(t0.Add(time.Hour))
	_, err = m.Encrypt([]byte("after-expiry"))
	if !errors.Is(err, ErrKeyExpired) {
		t.Fatalf("到期加密应返回 ErrKeyExpired，实际 %v", err)
	}
	if got := m.Stats().ExpiredRejects; got != 1 {
		t.Fatalf("到期拒绝计数应为 1，实际 %d", got)
	}
	if got := m.Stats().Encrypts; got != 1 {
		t.Fatalf("被拒尝试不得计入成功加密，Encrypts=%d", got)
	}

	// 再试一次仍被拒，且不会因为报错而产生新版本。
	_, err = m.Encrypt([]byte("after-expiry-2"))
	if !errors.Is(err, ErrKeyExpired) {
		t.Fatalf("第二次到期使用也应被拒：%v", err)
	}
	if m.CurrentVersion() != 1 || m.RetainedCount() != 1 {
		t.Fatal("拒绝路径不得触发轮换或新增版本")
	}
}

func TestHistoryDataDecryptsAcrossRotationAndExpiry(t *testing.T) {
	t0 := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := NewManualClock(t0)
	m, err := NewManager(DefaultPolicy(), WithClock(clk), WithKeySource(DeterministicKeySource("history")))
	if err != nil {
		t.Fatal(err)
	}

	const n = 24
	envelopes := make([][]byte, n)
	plaintexts := make([][]byte, n)
	for i := 0; i < n; i++ {
		clk.Advance(24 * time.Hour) // 历史数据在 v1 寿命内逐日封存
		msg := []byte(fmt.Sprintf("历史档案-%03d", i))
		s, err := m.Encrypt(msg)
		if err != nil {
			t.Fatalf("封存历史 %d 失败：%v", i, err)
		}
		if s.Version != 1 {
			t.Fatalf("历史数据应全部由 v1 封存，第 %d 份是 v%d", i, s.Version)
		}
		envelopes[i] = s.Data
		plaintexts[i] = msg
	}

	// 到达 657 天阈值，轮换到 v2。
	clk.Set(t0.Add(657 * 24 * time.Hour))
	v2, did, err := m.RotateIfDue()
	if err != nil || !did || v2.Version != 2 {
		t.Fatalf("阈值轮换失败：v2=%+v did=%v err=%v", v2, did, err)
	}
	s2, err := m.Encrypt([]byte("v2-new-record"))
	if err != nil || s2.Version != 2 {
		t.Fatalf("轮换后应使用 v2：s=%+v err=%v", s2, err)
	}

	// v2 到自身阈值后再轮换 v3，时钟已远超 v1 的两年到期点。
	clk.Set(v2.RotateAt)
	v3, did, err := m.RotateIfDue()
	if err != nil || !did || v3.Version != 3 {
		t.Fatalf("v2 阈值轮换失败：v3=%+v did=%v err=%v", v3, did, err)
	}
	clk.Advance(24 * time.Hour)

	// 关键验收：v1 已过期、已退役，但 24 份历史信封全部按信封版本解出。
	for i, env := range envelopes {
		pt, ver, _, derr := m.Decrypt(env)
		if derr != nil {
			t.Fatalf("历史档案 %d 解密失败：%v", i, derr)
		}
		if ver != 1 {
			t.Fatalf("历史档案 %d 应由 v1 解出，实际 v%d", i, ver)
		}
		if !bytes.Equal(pt, plaintexts[i]) {
			t.Fatalf("历史档案 %d 明文不一致", i)
		}
	}
	pt, ver, _, err := m.Decrypt(s2.Data)
	if err != nil || ver != 2 || !bytes.Equal(pt, []byte("v2-new-record")) {
		t.Fatalf("v2 信封解密异常：pt=%q ver=%d err=%v", pt, ver, err)
	}
	if st := m.Stats(); st.DecryptFailed != 0 || st.RetainedVersions != 3 {
		t.Fatalf("解密失败应为 0 且保留 3 个版本：%+v", st)
	}
	if got := m.Versions(); len(got) != 3 || got[0] != 1 || got[2] != 3 {
		t.Fatalf("版本列表异常：%v", got)
	}
}

func TestEnvelopeFailureModes(t *testing.T) {
	m, err := NewManager(DefaultPolicy(), WithKeySource(DeterministicKeySource("envelope")))
	if err != nil {
		t.Fatal(err)
	}
	s, err := m.Encrypt([]byte("secret-payload"))
	if err != nil {
		t.Fatal(err)
	}

	// 篡改信封里的版本号 → 版本查不到（且头部 AAD 也会失败，但取钥先报未知版本）。
	badVer := append([]byte(nil), s.Data...)
	badVer[4] = 0
	badVer[5] = 0
	badVer[6] = 0
	badVer[7] = 99
	_, ver, _, err := m.Decrypt(badVer)
	if !errors.Is(err, ErrUnknownVersion) || ver != 99 {
		t.Fatalf("篡改版本应返回 ErrUnknownVersion(ver=99)：ver=%d err=%v", ver, err)
	}

	// 篡改密文末尾（GCM 标签）→ 认证失败。
	tampered := append([]byte(nil), s.Data...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, _, _, err := m.Decrypt(tampered); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("篡改密文应返回 ErrDecrypt，实际 %v", err)
	}

	// 截断信封 → 格式错误。
	if _, _, _, err := m.Decrypt(s.Data[:len(s.Data)-20]); !errors.Is(err, ErrBadEnvelope) {
		t.Fatalf("截断信封应返回 ErrBadEnvelope，实际 %v", err)
	}

	// 另一把密钥源的环：版本号相同但材料不同 → GCM 认证失败，
	// 证明“按版本取钥”依赖环中保留的正确材料。
	other, err := NewManager(DefaultPolicy(), WithKeySource(DeterministicKeySource("different-source")))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := other.Decrypt(s.Data); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("异源密钥应解密失败：%v", err)
	}
	if st := m.Stats(); st.DecryptFailed != 3 {
		t.Fatalf("三次失败解密应计数 3，实际 %d", st.DecryptFailed)
	}
}

func TestAuditHookObservesLifecycle(t *testing.T) {
	var mu sync.Mutex
	var events []AuditEvent
	m, err := NewManager(DefaultPolicy(),
		WithKeySource(DeterministicKeySource("hook")),
		WithAuditHook(func(e AuditEvent) {
			mu.Lock()
			events = append(events, e)
			mu.Unlock()
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Encrypt([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Rotate(); err != nil {
		t.Fatal(err)
	}
	s, err := m.Encrypt([]byte("b"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := m.Decrypt(s.Data); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	var types []string
	var sawRotate, sawEncV2, sawDecV2 bool
	for _, e := range events {
		types = append(types, e.Type)
		if e.Type == EventRotate && e.NewVersion == 2 {
			sawRotate = true
		}
		if e.Type == EventEncrypt && e.Version == 2 {
			sawEncV2 = true
		}
		if e.Type == EventDecrypt && e.Version == 2 && e.OK {
			sawDecV2 = true
		}
	}
	if !sawRotate || !sawEncV2 || !sawDecV2 {
		t.Fatalf("审计事件不完整：%v", types)
	}
}

// TestConcurrentEncryptDecryptVersionConsistency 在轮换持续发生时并发加解密，
// 验证每一轮“加密返回版本 == 信封版本 == 解密返回版本”，且零失败。
func TestConcurrentEncryptDecryptVersionConsistency(t *testing.T) {
	m, err := NewManager(DefaultPolicy()) // 系统时钟；轮换由本测试显式驱动
	if err != nil {
		t.Fatal(err)
	}

	const workers = 16
	const rounds = 80
	const rotators = 2
	const rotationsEach = 12

	start := make(chan struct{})
	var wg sync.WaitGroup
	var encErrs, decErrs, mismatches atomic.Int64
	var paired atomic.Int64

	for r := 0; r < rotators; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < rotationsEach; i++ {
				if _, rerr := m.Rotate(); rerr != nil {
					encErrs.Add(1)
				}
				time.Sleep(time.Millisecond) // 让轮换与工作线程的加解密窗口重叠
			}
		}()
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			for i := 0; i < rounds; i++ {
				msg := []byte(fmt.Sprintf("worker=%d round=%d payload-%08d", id, i, id*rounds+i))
				s, eerr := m.Encrypt(msg)
				if eerr != nil {
					encErrs.Add(1)
					continue
				}
				pt, ver, _, derr := m.Decrypt(s.Data)
				if derr != nil {
					decErrs.Add(1)
					continue
				}
				if ver != s.Version || !bytes.Equal(pt, msg) {
					mismatches.Add(1)
					continue
				}
				paired.Add(1)
				// 观测到的版本必须确实在环中保留。
				if _, ok := m.Version(ver); !ok {
					mismatches.Add(1)
				}
				time.Sleep(50 * time.Microsecond)
			}
		}(w)
	}

	close(start)
	wg.Wait()

	if encErrs.Load() != 0 {
		t.Fatalf("并发加密出现 %d 次错误", encErrs.Load())
	}
	if decErrs.Load() != 0 {
		t.Fatalf("并发解密出现 %d 次错误", decErrs.Load())
	}
	if mismatches.Load() != 0 {
		t.Fatalf("版本/明文不一致 %d 次", mismatches.Load())
	}
	if want := int64(workers * rounds); paired.Load() != want {
		t.Fatalf("完成配对轮次 %d，应为 %d", paired.Load(), want)
	}
	st := m.Stats()
	if st.DecryptFailed != 0 {
		t.Fatalf("统计解密失败 %d", st.DecryptFailed)
	}
	if wantVersions := 1 + rotators*rotationsEach; st.RetainedVersions != wantVersions {
		t.Fatalf("保留版本数=%d，应为 %d（所有轮换版本都要留着）", st.RetainedVersions, wantVersions)
	}
}
