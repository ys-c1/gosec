//go:build linux

package cap

import "testing"

func TestCap(t *testing.T) {
	s := Set{"net_admin": true, "sys_time": true}
	if !s.Has("net_admin") {
		t.Fatal("应具备")
	}
	if n := s.Drop([]string{"net_admin", "missing"}); n != 1 {
		t.Fatalf("应丢弃 1 个：%d", n)
	}
	if !Subset(Set{"sys_time": true}, s) {
		t.Fatal("应判子集")
	}
	if Subset(Set{"net_admin": true}, s) {
		t.Fatal("已丢弃不应为子集")
	}
}

func TestNamesCoverKernelRange(t *testing.T) {
	for i, name := range KnownNames() {
		if name == "" {
			t.Fatalf("编号 %d 名称为空", i)
		}
		if n, ok := Number(name); !ok || n != i {
			t.Fatalf("%q 回解编号为 %d,%v，期望 %d", name, n, ok, i)
		}
	}
	// 题面提到的两项必须在表里。
	if n, ok := Number("net_admin"); !ok || n != 12 {
		t.Fatalf("net_admin 编号错误：%d,%v", n, ok)
	}
	if n, ok := Number("sys_time"); !ok || n != 25 {
		t.Fatalf("sys_time 编号错误：%d,%v", n, ok)
	}
	if _, ok := Number("checkpoint_restore"); !ok {
		t.Fatal("缺少 checkpoint_restore")
	}
}

func TestParseAliases(t *testing.T) {
	for _, text := range []string{
		"net_bind_service,net_raw",
		"10 13",
		"CAP_NET_BIND_SERVICE CAP_NET_RAW",
		"NET_BIND_SERVICE;net_raw",
		"  net_bind_service ,  net_raw  ",
	} {
		m, err := Parse(text)
		if err != nil {
			t.Fatalf("%q 解析失败：%v", text, err)
		}
		if m != MustParse("net_bind_service,net_raw") {
			t.Fatalf("%q 解析为 %q", text, m)
		}
	}
	if m, err := Parse(""); err != nil || m != 0 {
		t.Fatalf("空串应为空位图：%v %v", m, err)
	}
	if _, err := Parse("bogus"); err == nil {
		t.Fatal("未知能力应报错")
	}
	if _, err := Parse("64"); err == nil {
		t.Fatal("超出位宽应报错")
	}
}

func TestMaskOps(t *testing.T) {
	m := MustParse("net_admin,net_raw")
	if !m.Has(12) || !m.Has(13) || m.Has(25) {
		t.Fatalf("位图不对：%s", m)
	}
	if m.Count() != 2 {
		t.Fatalf("位数不对：%d", m.Count())
	}
	if m.With(25).Without(12) != MustParse("net_raw,sys_time") {
		t.Fatal("置位/清位不对")
	}
	if !m.Subset(MustParse("chown,net_admin,net_raw")) {
		t.Fatal("应为子集")
	}
	if m.Subset(MustParse("net_raw")) {
		t.Fatal("不应为子集")
	}
	if got := MustParse("net_admin,net_raw,chown").MaskDiff(m); got != MustParse("chown") {
		t.Fatalf("差集不对：%s", got)
	}
	if h := m.Hex(); h != "0x3000" {
		t.Fatalf("十六进制不对：%s", h)
	}
	if got := Union(MustParse("net_admin"), MustParse("net_raw")); got != m {
		t.Fatalf("并集不对：%s", got)
	}
	if got := MaskSet(m); len(got) != 2 || !got["net_admin"] || got["net_raw"] == false {
		t.Fatalf("展开不对：%v", got)
	}
	if _, err := (Set{"net_raw": true, "bogus": true}).Mask(); err == nil {
		t.Fatal("未知能力转位图应报错")
	}
}

func TestSnapshotExcess(t *testing.T) {
	s := Snapshot{
		Caps:       Caps{Effective: MustParse("net_admin"), Permitted: MustParse("sys_time"), Inheritable: 0},
		Bounding:   MustParse("net_admin"),
		Ambient:    MustParse("net_raw"),
		NoNewPrivs: true,
	}
	allow := MustParse("net_raw")
	if got := s.Excess(allow); got != MustParse("net_admin,sys_time") {
		t.Fatalf("持有越界不对：%s", got)
	}
	if got := s.BoundingExcess(allow); got != MustParse("net_admin") {
		t.Fatalf("边界越界不对：%s", got)
	}
	if got := s.StrictExcess(allow); got != MustParse("net_admin,sys_time") {
		t.Fatalf("严格越界不对：%s", got)
	}
	capped := Snapshot{Caps: Caps{Effective: MustParse("net_bind_service,net_raw"),
		Permitted: MustParse("net_bind_service,net_raw"), Inheritable: MustParse("net_bind_service,net_raw")},
		Bounding: MustParse("net_bind_service,net_raw"), NoNewPrivs: true}
	if !capped.Equal(capped) {
		t.Fatal("自身应相等")
	}
	if excess := capped.StrictExcess(MustParse("net_bind_service,net_raw")); excess != 0 {
		t.Fatalf("白名单内不应越界：%s", excess)
	}
}
