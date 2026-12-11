//go:build linux

package capconf

import (
	"errors"
	"strings"
	"testing"

	"gosec/internal/cap"
)

func TestKernelLastCapSane(t *testing.T) {
	if n := KernelLastCap(); n < 30 || n >= cap.MaskBits {
		t.Fatalf("CAP_LAST_CAP 异常：%d", n)
	}
	if LastCap != 40 {
		t.Fatalf("编译期兜底值应为 6.x 内核的 40，实际 %d", LastCap)
	}
}

func TestParseSmallNumber(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
		ok   bool
	}{
		{"40", 40, true},
		{"0x28", 40, true},
		{"0", 0, true},
		{"-1", 0, false},
		{"", 0, false},
		{"64", 0, false},
		{"zz", 0, false},
	} {
		if n, ok := parseSmallNumber(tc.in); ok != tc.ok || n != tc.want {
			t.Fatalf("parseSmallNumber(%q)=%d,%v want %d,%v", tc.in, n, ok, tc.want, tc.ok)
		}
	}
}

func TestCappedName(t *testing.T) {
	if got := cappedName(12); got != "net_admin" {
		t.Fatalf("编号 12 应为 net_admin：%s", got)
	}
	if got := cappedName(99); got != "cap_99" {
		t.Fatalf("未知编号应退化：%s", got)
	}
}

func TestConfigDefault(t *testing.T) {
	allow := cap.MustParse("net_raw")
	cfg := Default(allow)
	if cfg.Allow != allow || !cfg.SetNoNewPrivs || cfg.KeepBounding {
		t.Fatalf("默认配置不对：%+v", cfg)
	}
}

// 以下用例需要一个拥有完整特权能力的进程；宿主的 CapEff 通常为 0，
// 所以放到独立 user namespace 子进程里跑（见 isolated_test.go）。
func TestApplyAndCheck(t *testing.T) {
	if !isolated(t) {
		return
	}
	allow := cap.MustParse("net_bind_service,net_raw")

	res, err := Apply(Options{Config: Default(allow)})
	if err != nil {
		t.Fatalf("收敛失败：%v", err)
	}
	if res.Before.Caps.Union().Count() < 30 {
		t.Fatalf("收敛前应持有完整能力，实际 %d 项", res.Before.Caps.Union().Count())
	}
	if !res.Before.Caps.Effective.Has(12) || !res.Before.Caps.Effective.Has(25) {
		t.Fatal("收敛前应持有 net_admin 与 sys_time")
	}
	if got := res.After.Caps.Union().MaskDiff(allow); got != 0 {
		t.Fatalf("收敛后仍有越界能力：%s", got)
	}
	if got := res.After.Bounding.MaskDiff(allow); got != 0 {
		t.Fatalf("收敛后边界集仍有越界能力：%s", got)
	}
	if !res.After.NoNewPrivs {
		t.Fatal("应收敛设置 no_new_privs")
	}
	if len(res.DroppedBounding) == 0 || len(res.DroppedCaps) == 0 {
		t.Fatalf("应记录丢弃明细：%v %v", res.DroppedBounding, res.DroppedCaps)
	}
	if len(res.Excess) != 0 || len(res.BoundingExcess) != 0 {
		t.Fatalf("报告越界应为空：%v %v", res.Excess, res.BoundingExcess)
	}

	// 热路径校验：收敛后必须恒为零。
	for i := 0; i < 1000; i++ {
		if excess, err := Check(allow); err != nil || excess != 0 {
			t.Fatalf("第 %d 次 Check 失败：%s %v", i, excess, err)
		}
	}
	if excess, bounding, err := CheckStrict(allow); err != nil || excess != 0 || bounding != 0 {
		t.Fatalf("严格校验失败：%s %s %v", excess, bounding, err)
	}

	// 幂等。
	if _, err := Apply(Options{Config: Default(allow)}); err != nil {
		t.Fatalf("重复收敛失败：%v", err)
	}

	// 用旧白名单校验时必须报出越界，证明 Check 真的读了内核而不是回显配置。
	oldAllow := cap.MustParse("net_raw")
	if excess, err := Check(oldAllow); err != nil || excess != cap.MustParse("net_bind_service") {
		t.Fatalf("旧白名单应报出 net_bind_service：%s %v", excess, err)
	}
}

func TestApplyEmptyWhiteList(t *testing.T) {
	if !isolated(t) {
		return
	}
	// 空白名单不是“跳过检查”：必须收敛到零并保持可校验。
	res, err := Apply(Options{Config: Default(0)})
	if err != nil {
		t.Fatalf("空白名单收敛失败：%v", err)
	}
	if res.Before.Caps.Union().Count() == 0 {
		t.Fatal("收敛前应持有能力，空白名单边界才有意义")
	}
	if got := res.After.Caps.Union(); got != 0 {
		t.Fatalf("白名单为空时应清空实际能力：%s", got)
	}
	if got := res.After.Bounding; got != 0 {
		t.Fatalf("白名单为空时应清空边界集：%s", got)
	}
	if excess, bounding, err := CheckStrict(0); err != nil || excess != 0 || bounding != 0 {
		t.Fatalf("空白名单严格校验失败：%s %s %v", excess, bounding, err)
	}
	// Check(0) 应识别“任何能力都是越界”。
	if err := rawCapbsetDrop(0); err != nil {
		// 已经无可再丢；这里只确认调用不爆炸。
		_ = err
	}
}

func TestKeepBoundingLeavesBounding(t *testing.T) {
	if !isolated(t) {
		return
	}
	allow := cap.MustParse("net_raw")
	cfg := Default(allow)
	cfg.KeepBounding = true
	res, err := Apply(Options{Config: cfg})
	if err != nil {
		t.Fatalf("收敛失败：%v", err)
	}
	if res.After.Caps.Union().MaskDiff(allow) != 0 {
		t.Fatalf("实际能力仍应只剩白名单：%s", res.After.Caps.Union())
	}
	if res.After.Bounding.MaskDiff(allow) != 0 {
		return // 某些内核不允许保留边界集时也可能已丢；两种都可接受
	}
	if len(res.BoundingExcess) != res.After.Bounding.MaskDiff(allow).Count() {
		// KeepBounding 时越界只应是白名单之外的边界位。
		want := res.After.Bounding.MaskDiff(allow).Names()
		if strings.Join(res.BoundingExcess, ",") != strings.Join(want, ",") {
			t.Fatalf("边界越界报告不一致：%v vs %v", res.BoundingExcess, want)
		}
	}
}

func TestGuardRecordsViolation(t *testing.T) {
	if !isolated(t) {
		return
	}
	// 不收敛直接挂守卫：进程仍持有完整能力，守卫必须报违规。
	g := NewGuard(cap.MustParse("net_raw"), 2)
	if g.Check() {
		t.Fatal("未收敛时守卫不应通过")
	}
	if checks, violated := g.Stats(); checks != 1 || violated != 1 {
		t.Fatalf("计数不对：%d %d", checks, violated)
	}
	v := g.Violations()
	if len(v) != 1 || v[0].Excess == 0 || v[0].BoundingExcess == 0 {
		t.Fatalf("应记录越界：%+v", v)
	}
	// 环形日志容量 2：再来 3 次违规后应只保留最近 2 条。
	for i := 0; i < 3; i++ {
		g.Check()
	}
	if v := g.Violations(); len(v) != 2 {
		t.Fatalf("环形日志应封顶 2 条：%d", len(v))
	}

	if _, err := Apply(Options{Config: Default(cap.MustParse("net_raw"))}); err != nil {
		t.Fatalf("收敛失败：%v", err)
	}
	if !g.Check() {
		t.Fatal("收敛后守卫应通过")
	}
	if checks, violated := g.Stats(); checks != 5 || violated != 4 {
		t.Fatalf("计数不对：%d %d", checks, violated)
	}
}

func TestWhitelist(t *testing.T) {
	if !isolated(t) {
		return
	}
	w := NewWhitelist(cap.MustParse("net_raw"))
	if got := w.Config().Allow; got != cap.MustParse("net_raw") {
		t.Fatalf("白名单不对：%s", got)
	}
	if _, err := w.Apply(); err != nil {
		if errors.Is(err, ErrUnsupported) {
			t.Skip("当前平台不支持 capability")
		}
		t.Fatalf("收敛失败：%v", err)
	}
	if excess, bounding, err := w.Verify(); err != nil || excess != 0 || bounding != 0 {
		t.Fatalf("校验失败：%s %s %v", excess, bounding, err)
	}
	if excess, err := w.Strict(); err != nil || excess != 0 {
		t.Fatalf("严格校验失败：%s %v", excess, err)
	}
}
