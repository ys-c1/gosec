package devaccess

import "testing"

func TestDevaccess(t *testing.T) {
	rs := []Rule{{Major: 1, Minor: 3, Allow: true}, {Major: 1, Minor: 5, Allow: false}}
	if !Decide(rs, 1, 3, false) {
		t.Fatal("应允许")
	}
	if Decide(rs, 1, 5, true) {
		t.Fatal("应拒绝")
	}
	if !Decide(rs, 9, 9, true) {
		t.Fatal("未命中应按默认允许")
	}
	if Decide(rs, 9, 9, false) {
		t.Fatal("未命中应按默认拒绝")
	}
}

// 容器最小白名单：null/zero/full/random/urandom/tty 字符设备，
// 以及容器自己的根盘（253,0）。宿主 SCSI 磁盘（主设备号 8）不在表里。
func containerPolicy(t *testing.T) *Policy {
	t.Helper()
	p, err := Compile([]RangeRule{
		{Kind: Char, Major: 1, MinorLo: 3, MinorHi: 3, Allow: true},    // /dev/null
		{Kind: Char, Major: 1, MinorLo: 5, MinorHi: 5, Allow: true},    // /dev/zero
		{Kind: Char, Major: 1, MinorLo: 7, MinorHi: 7, Allow: true},    // /dev/full
		{Kind: Char, Major: 1, MinorLo: 8, MinorHi: 9, Allow: true},    // random, urandom
		{Kind: Char, Major: 5, MinorLo: 0, MinorHi: 0, Allow: true},    // /dev/tty
		{Kind: Block, Major: 253, MinorLo: 0, MinorHi: 0, Allow: true}, // 容器根盘
	})
	if err != nil {
		t.Fatalf("编译白名单失败: %v", err)
	}
	return p
}

// 验收 1：白名单外设备全部拒绝、默认拒绝不可被调用方绕过。
func TestDefaultDenyAndWhitelist(t *testing.T) {
	p := containerPolicy(t)

	// 白名单内：放行
	allowed := []struct {
		kind         Kind
		major, minor int
	}{
		{Char, 1, 3}, {Char, 1, 5}, {Char, 1, 9}, {Char, 5, 0}, {Block, 253, 0},
	}
	for _, d := range allowed {
		if !p.Decide(d.kind, d.major, d.minor) {
			t.Fatalf("白名单内设备 (%v,%d,%d) 被拒", d.kind, d.major, d.minor)
		}
	}

	// 白名单外：宿主磁盘、分区、nvme、未知设备全部拒绝
	denied := []struct {
		kind         Kind
		major, minor int
	}{
		{Block, 8, 0}, // /dev/sda 宿主整块盘
		{Block, 8, 1}, // /dev/sda1
		{Block, 8, 15},
		{Block, 259, 0}, // nvme
		{Block, 253, 1}, // 其他容器的 dm 设备
		{Char, 1, 1},    // /dev/mem
		{Char, 1, 2},    // /dev/kmem
		{Char, 4, 0},    // tty0
		{Block, 99, 99},
	}
	for _, d := range denied {
		if p.Decide(d.kind, d.major, d.minor) {
			t.Fatalf("白名单外设备 (%v,%d,%d) 被放行", d.kind, d.major, d.minor)
		}
	}
}

// 验收边界：设备号恰好等于规则边界时不退化（闭区间，两端都命中）。
func TestRangeBoundary(t *testing.T) {
	p, err := Compile([]RangeRule{
		{Kind: Block, Major: 8, MinorLo: 0, MinorHi: 15, Allow: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Decide(Block, 8, 0) {
		t.Fatal("下界 minor=0 应命中")
	}
	if !p.Decide(Block, 8, 15) {
		t.Fatal("上界 minor=15 应命中，边界上不得退化")
	}
	if p.Decide(Block, 8, 16) {
		t.Fatal("上界外侧 minor=16 应拒绝")
	}
	if p.Decide(Block, 8, -1) {
		t.Fatal("非法次设备号应失败关闭")
	}
}

// 次设备号通配：漏配次设备号不再留洞，8:* 一次覆盖整块 SCSI 主设备号。
func TestMinorWildcard(t *testing.T) {
	p, err := Compile([]RangeRule{
		{Kind: Block, Major: 8, MinorLo: MinorAny, MinorHi: MinorAny, Allow: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []int{0, 1, 15, 255, 1 << 20} {
		if !p.Decide(Block, 8, m) {
			t.Fatalf("通配规则应覆盖 minor=%d", m)
		}
	}
	if p.Decide(Char, 8, 0) {
		t.Fatal("块设备规则不得泄漏到字符设备")
	}
}

// 主设备号通配 + 类型 Any。
func TestMajorWildcardAndAnyKind(t *testing.T) {
	p, err := Compile([]RangeRule{
		{Kind: Any, Major: MajorAny, MinorLo: MinorAny, MinorHi: MinorAny, Allow: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Decide(Block, 123, 456) || !p.Decide(Char, 123, 456) {
		t.Fatal("Any+通配规则应对两类设备全部放行")
	}
}

// 块/字符设备同号不串权。
func TestKindIsolation(t *testing.T) {
	p, err := Compile([]RangeRule{
		{Kind: Block, Major: 253, MinorLo: 0, MinorHi: 0, Allow: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Decide(Block, 253, 0) {
		t.Fatal("块设备 (253,0) 应放行")
	}
	if p.Decide(Char, 253, 0) {
		t.Fatal("同号字符设备不得搭车放行")
	}
}

// 规则重叠：一律按书写顺序首条命中，单值区间与宽区间地位相同。
func TestPrecedence(t *testing.T) {
	p, err := Compile([]RangeRule{
		{Kind: Block, Major: 8, MinorLo: 0, MinorHi: 15, Allow: false},
		{Kind: Block, Major: 8, MinorLo: 1, MinorHi: 1, Allow: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.Decide(Block, 8, 1) {
		t.Fatal("首条区间规则覆盖 (8,1)，应拒绝")
	}
	if p.Decide(Block, 8, 3) {
		t.Fatal("(8,3) 只命中首条拒绝规则")
	}

	// 顺序反过来：窄规则在前就放行，宽规则在后不翻案。
	p2, err := Compile([]RangeRule{
		{Kind: Block, Major: 8, MinorLo: 3, MinorHi: 3, Allow: true},
		{Kind: Block, Major: 8, MinorLo: 0, MinorHi: 15, Allow: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p2.Decide(Block, 8, 3) {
		t.Fatal("靠前的窄规则应放行 (8,3)")
	}
	if p2.Decide(Block, 8, 2) {
		t.Fatal("(8,2) 只命中靠后的宽规则，应拒绝")
	}

	// 重复规则同样首条生效。
	p3, err := Compile([]RangeRule{
		{Kind: Block, Major: 8, MinorLo: 0, MinorHi: 0, Allow: true},
		{Kind: Block, Major: 8, MinorLo: 0, MinorHi: 0, Allow: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p3.Decide(Block, 8, 0) {
		t.Fatal("重复规则应首条生效")
	}
}

// 编译期拒绝非法规则，非法查询失败关闭。
func TestInvalidRulesAndInputs(t *testing.T) {
	bad := []RangeRule{
		{Kind: Kind(9), Major: 1, MinorLo: 0, MinorHi: 0},
		{Kind: Block, Major: -2, MinorLo: 0, MinorHi: 0},
		{Kind: Block, Major: 1, MinorLo: 5, MinorHi: 3},
		{Kind: Block, Major: 1, MinorLo: MinorAny, MinorHi: 4},
		{Kind: Block, Major: 1, MinorLo: -3, MinorHi: -3},
	}
	for i, r := range bad {
		if _, err := Compile([]RangeRule{r}); err == nil {
			t.Fatalf("非法规则 %d 应编译失败", i)
		}
	}

	p := containerPolicy(t)
	for _, q := range []struct {
		kind         Kind
		major, minor int
	}{
		{Kind(9), 8, 0}, {Block, -1, 0}, {Block, 8, -1},
	} {
		if p.Decide(q.kind, q.major, q.minor) {
			t.Fatalf("非法查询 (%v,%d,%d) 应拒绝", q.kind, q.major, q.minor)
		}
	}
}
