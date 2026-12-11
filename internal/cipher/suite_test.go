package cipher

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
)

// TestSuiteTableShape 校验 40 种组合的规范表：数量、ID 唯一且连续、
// 每个组合的参数都落在声明过的轴上。
func TestSuiteTableShape(t *testing.T) {
	ss := Suites()
	if len(ss) != MaxSuites {
		t.Fatalf("应恰好 %d 种组合，实际 %d", MaxSuites, len(ss))
	}
	if AllSuites().Count() != MaxSuites {
		t.Fatalf("AllSuites 位数应为 %d：%d", MaxSuites, AllSuites().Count())
	}
	seen := map[string]bool{}
	for i, s := range ss {
		if int(s.ID) != i {
			t.Fatalf("组合 %d 的 ID 应为 %d，实际 %d", i, i, s.ID)
		}
		if seen[s.Name] {
			t.Fatalf("组合名重复：%s", s.Name)
		}
		seen[s.Name] = true
		if _, ok := LookupSuite(s.Name); !ok {
			t.Fatalf("LookupSuite 找不到：%s", s.Name)
		}
	}
	if len(seen) != 5*2*4 {
		t.Fatalf("轴组合数应为 5×2×4=40：%d", len(seen))
	}
	if _, ok := LookupSuite("no-such-suite"); ok {
		t.Fatal("未知组合不应查找成功")
	}
}

// TestNegotiateIsSetBased 验证协商只由集合决定：与顺序、重复、方向无关。
func TestNegotiateIsSetBased(t *testing.T) {
	a := OfferOf(1, 5, 17, 39)
	b := OfferOf(5, 9, 17)
	got, ok := Negotiate(a, b)
	if !ok || got.ID != 5 {
		t.Fatalf("应选中优先级最高的公共项 5：%v %v", got.Name, ok)
	}
	if rev, ok := Negotiate(b, a); !ok || rev.ID != got.ID {
		t.Fatalf("协商必须对称：%v vs %v", rev.Name, got.Name)
	}
	// 同一集合换一种构造顺序，结果不变。
	if again, _ := Negotiate(OfferOf(39, 17, 5, 1), OfferOf(17, 5, 9)); again.ID != 5 {
		t.Fatalf("构造顺序影响结果：%v", again.Name)
	}
	if _, ok := Negotiate(OfferOf(1), OfferOf(2)); ok {
		t.Fatal("无交集不应协商成功")
	}
	if _, ok := Negotiate(0, AllSuites()); ok {
		t.Fatal("空集合不应协商成功")
	}
}

// TestNegotiateIgnoresBitsOutsideSpace 边界：集合里混入越界位不应影响结果。
func TestNegotiateIgnoresBitsOutsideSpace(t *testing.T) {
	noisy := AllSuites() | Offer(1)<<63 | Offer(1)<<45
	got, ok := Negotiate(noisy, OfferOf(39))
	if !ok || got.ID != 39 {
		t.Fatalf("越界位应被忽略，结果应为 39：%v %v", got.Name, ok)
	}
	if noisy.Has(45) {
		t.Fatal("Has 不应认越界的 45 号")
	}
}

// TestNegotiateIdenticalSets 边界：两端支持完全相同的组合时不退化。
// 全集对全集、单元素对单元素，都必须命中优先级最高的那一个。
func TestNegotiateIdenticalSets(t *testing.T) {
	full, ok := Negotiate(AllSuites(), AllSuites())
	if !ok || full.ID != 0 {
		t.Fatalf("全集对全集应选 0 号：%v %v", full.Name, ok)
	}
	for _, id := range []SuiteID{0, 7, 23, 39} {
		one := OfferOf(id)
		got, ok := Negotiate(one, one)
		if !ok || got.ID != id {
			t.Fatalf("单元素对自身应选 %d：%v %v", id, got.Name, ok)
		}
	}
}

// TestNegotiateEverySuite 穷举 40 种组合：每一个单独提出都能与全集协商成功并选中自身。
func TestNegotiateEverySuite(t *testing.T) {
	for _, s := range Suites() {
		if got, ok := Negotiate(OfferOf(s.ID), AllSuites()); !ok || got.ID != s.ID {
			t.Fatalf("%s 单独协商失败或选错：%v %v", s.Name, got.Name, ok)
		}
	}
}

func TestOfferFromNames(t *testing.T) {
	o, err := OfferFromNames("x25519-aes-256-gcm-sha256", "p384-aes-128-gcm-sha512")
	if err != nil {
		t.Fatal(err)
	}
	if o != OfferOf(0, 3*8+1*4+3) {
		t.Fatalf("按名构造的集合不对：%b", o)
	}
	if _, err := OfferFromNames("nope"); !errors.Is(err, ErrUnknownSuite) {
		t.Fatalf("未知组合应报 ErrUnknownSuite：%v", err)
	}
	if o.String() != "x25519-aes-256-gcm-sha256,p384-aes-128-gcm-sha512" {
		t.Fatalf("String 输出不对：%s", o)
	}
}

// TestNegotiateMatchesBruteForce 用穷举基准（逐组试，等价于旧实现）
// 校验位图协商在任意集合上都给出同一答案。
func TestNegotiateMatchesBruteForce(t *testing.T) {
	naive := func(a, b Offer) (Suite, bool) {
		for _, s := range Suites() {
			if a.Has(s.ID) && b.Has(s.ID) {
				return s, true
			}
		}
		return Suite{}, false
	}
	rnd := uint64(0x9e3779b97f4a7c15)
	next := func() uint64 { rnd ^= rnd << 13; rnd ^= rnd >> 7; rnd ^= rnd << 17; return rnd }
	for i := 0; i < 5000; i++ {
		a := Offer(next() & uint64(AllSuites()))
		b := Offer(next() & uint64(AllSuites()))
		got, gok := Negotiate(a, b)
		want, wok := naive(a, b)
		if gok != wok || (gok && got.ID != want.ID) {
			t.Fatalf("集合 a=%b b=%b：位图给出 %v/%v，穷举给出 %v/%v",
				uint64(a), uint64(b), got.Name, gok, want.Name, wok)
		}
	}
}

// TestHandshakeAllSuites 逐一跑通 40 种组合的完整握手，验证每条曲线 ×
// 每种 AEAD 密钥长度 × 每种 KDF 哈希的派生路径都可用，且两端一致。
func TestHandshakeAllSuites(t *testing.T) {
	for _, s := range Suites() {
		s := s
		t.Run(s.Name, func(t *testing.T) {
			c, err := NewClient(Config{Offer: OfferOf(s.ID)})
			if err != nil {
				t.Fatal(err)
			}
			srv := NewServer(Config{Offer: OfferOf(s.ID)})
			cr, sr, err := Run(context.Background(), c, srv)
			if err != nil {
				t.Fatalf("%s 握手失败：%v", s.Name, err)
			}
			if cr.Suite.ID != s.ID || sr.Suite.ID != s.ID {
				t.Fatalf("两端应选中 %s：client=%s server=%s", s.Name, cr.Suite.Name, sr.Suite.Name)
			}
			if cr.KeyCheck != sr.KeyCheck {
				t.Fatal("两端转录摘要不一致")
			}
		})
	}
}

// TestHandshakeNegotiatesHighestCommon 验证服务端在 40 组候选中只挑
// 规范优先级最高的公共项，而不是客户端列出的第一项。
func TestHandshakeNegotiatesHighestCommon(t *testing.T) {
	client := OfferOf(3, 20, 40-1)
	server := OfferOf(3, 20, 40-1)
	c, err := NewClient(Config{Offer: client})
	if err != nil {
		t.Fatal(err)
	}
	cr, sr, err := Run(context.Background(), c, NewServer(Config{Offer: server}))
	if err != nil {
		t.Fatal(err)
	}
	if cr.Suite.ID != 3 || sr.Suite.ID != 3 {
		t.Fatalf("应选中公共项中优先级最高的 3 号：%s", cr.Suite.Name)
	}
}

// TestHandshakeNoCommonSuite 验证交集为空时明确失败，不悄悄降级。
func TestHandshakeNoCommonSuite(t *testing.T) {
	c, err := NewClient(Config{Offer: OfferOf(0)})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = Run(context.Background(), c, NewServer(Config{Offer: OfferOf(1)}))
	if !errors.Is(err, ErrNoCommonSuite) {
		t.Fatalf("应报 ErrNoCommonSuite：%v", err)
	}
	if _, err := NewClient(Config{}); !errors.Is(err, ErrNoCommonSuite) {
		t.Fatalf("空配置应报 ErrNoCommonSuite：%v", err)
	}
}

// TestHandshakeTamper 验证篡改任一握手字段都会在认证处失败。
func TestHandshakeTamper(t *testing.T) {
	c, err := NewClient(Config{Offer: AllSuites()})
	if err != nil {
		t.Fatal(err)
	}
	sh, _, err := NewServer(Config{Offer: AllSuites()}).Handle(context.Background(), c.Hello())
	if err != nil {
		t.Fatal(err)
	}
	tagAt := len(sh) - 32
	for _, i := range []int{4, 5, 6, 22, 24, tagAt, len(sh) - 1} {
		bad := append([]byte{}, sh...)
		bad[i] ^= 0x01
		cc, err := NewClient(Config{Offer: AllSuites()})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := cc.Finish(context.Background(), bad); err == nil {
			t.Fatalf("篡改第 %d 字节后仍握手成功", i)
		}
	}
}

// TestHandshakeBadStates 验证阶段顺序被强制：跳步、重放都报 ErrWrongState。
func TestHandshakeBadStates(t *testing.T) {
	ctx := context.Background()
	c, err := NewClient(Config{Offer: AllSuites()})
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(Config{Offer: AllSuites()})
	sh, _, err := s.Handle(ctx, c.Hello())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Handle(ctx, c.Hello()); !errors.Is(err, ErrWrongState) {
		t.Fatalf("服务端重复处理 ClientHello 应报阶段错误：%v", err)
	}
	done, _, err := c.Finish(ctx, sh)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Finish(ctx, sh); !errors.Is(err, ErrWrongState) {
		t.Fatalf("客户端重复 Finish 应报阶段错误：%v", err)
	}
	if err := s.Confirm(ctx, done); err != nil {
		t.Fatal(err)
	}
	if err := s.Confirm(ctx, done); !errors.Is(err, ErrWrongState) {
		t.Fatalf("服务端重复 Confirm 应报阶段错误：%v", err)
	}
}

// TestHandshakeContext 验证上下文取消能打断握手。
func TestHandshakeContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c, err := NewClient(Config{Offer: AllSuites()})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewServer(Config{Offer: AllSuites()}).Handle(ctx, c.Hello()); !errors.Is(err, ErrContextDone) {
		t.Fatalf("已取消的上下文应中断握手：%v", err)
	}
}

// TestHandshakeConcurrentConsistency 并发握手一致性：300 个连接同时握手，
// 每个连接观测到的协商结果与密钥确认必须与串行基线完全一致，不得撕裂。
func TestHandshakeConcurrentConsistency(t *testing.T) {
	const conns = 300
	ctx := context.Background()

	// 串行基线：每对配置的期望结果。
	type pair struct{ client, server Offer }
	pairs := make([]pair, 0, conns)
	expect := map[[2]uint64]SuiteID{}
	for i := 0; i < conns; i++ {
		// 每个连接用不同的集合形状，但同一形状的结果必须可复现。
		cl := OfferOf(SuiteID(i%MaxSuites), SuiteID((i+7)%MaxSuites), SuiteID((i*13+3)%MaxSuites))
		sv := OfferOf(SuiteID((i+7)%MaxSuites), SuiteID((i*13+3)%MaxSuites), SuiteID(i%MaxSuites))
		pairs = append(pairs, pair{cl, sv})
		if _, seen := expect[[2]uint64{uint64(cl), uint64(sv)}]; !seen {
			got, ok := Negotiate(cl, sv)
			if !ok {
				t.Fatalf("第 %d 对无交集", i)
			}
			expect[[2]uint64{uint64(cl), uint64(sv)}] = got.ID
		}
	}

	results := make([]Result, conns)
	errs := make([]error, conns)
	var wg sync.WaitGroup
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := NewClient(Config{Offer: pairs[i].client})
			if err != nil {
				errs[i] = err
				return
			}
			cr, sr, err := Run(ctx, c, NewServer(Config{Offer: pairs[i].server}))
			if err != nil {
				errs[i] = err
				return
			}
			if cr.Suite.ID != sr.Suite.ID || cr.KeyCheck != sr.KeyCheck {
				errs[i] = errors.New("两端结果撕裂")
				return
			}
			results[i] = cr
		}(i)
	}
	wg.Wait()
	for i := 0; i < conns; i++ {
		if errs[i] != nil {
			t.Fatalf("第 %d 个并发握手失败：%v", i, errs[i])
		}
		want := expect[[2]uint64{uint64(pairs[i].client), uint64(pairs[i].server)}]
		if results[i].Suite.ID != want {
			t.Fatalf("第 %d 个并发握手协商到 %s，期望 %s",
				i, results[i].Suite.Name, suiteList[want].Name)
		}
	}
}

// TestCurveAvailability 确认五种组在本机都能生成密钥，避免协商成功后
// 才发现某个组不可用（不支持时跳过对应组合的握手用例即可）。
func TestCurveAvailability(t *testing.T) {
	for _, g := range groups {
		for _, curve := range g.curves {
			if _, err := curve.GenerateKey(rand.Reader); err != nil {
				t.Fatalf("组 %s 不可用：%v", g.name, err)
			}
		}
	}
}
