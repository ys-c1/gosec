package perm

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPerm(t *testing.T) {
	if got := Apply(0o666, 0o022); got != 0o644 {
		t.Fatalf("应为 0644：%o", got)
	}
	if !WorldWritable(0o666) {
		t.Fatal("应判所有人可写")
	}
	if WorldWritable(0o644) {
		t.Fatal("不应判所有人可写")
	}
	if !SetuidBit(0o4755) {
		t.Fatal("应判设置位")
	}
	if Apply(-1, 0) != 0 {
		t.Fatal("非法输入应返回 0")
	}
}

func TestApplyBoundaries(t *testing.T) {
	cases := []struct {
		mode, umask, want int
	}{
		{0o666, 0o022, 0o644},
		{0o666, 0, 0o666}, // umask 0：不屏蔽任何位，不得退化成更紧权限
		{0o777, 0, 0o777}, // 目录基准的 umask 0 边界
		{0o666, 0o077, 0o600},
		{0o666, 0o777, 0o000}, // 全屏蔽
		{0o666, 0o022, 0o644},
		{0, 0, 0},
		{0o666, 0o022, Apply(0o666, 0o022)},
		{-1, 0o022, 0},
		{0o666, -1, 0},
		{0o4755, 0o022, 0o4755}, // setuid 位不在 umask 范围内
	}
	for _, c := range cases {
		if got := Apply(c.mode, c.umask); got != c.want {
			t.Errorf("Apply(%#o,%#o)=%#o want %#o", c.mode, c.umask, got, c.want)
		}
	}
}

func TestPolicyModes(t *testing.T) {
	p := MustPolicy(0o022)
	if p.FileMode() != 0o644 || p.DirMode() != 0o755 {
		t.Fatalf("默认策略不对：file=%#o dir=%#o", p.FileMode(), p.DirMode())
	}
	p0 := MustPolicy(0)
	if p0.FileMode() != 0o666 || p0.DirMode() != 0o777 {
		t.Fatalf("umask 0 边界不应退化：file=%#o dir=%#o", p0.FileMode(), p0.DirMode())
	}
	if _, err := NewPolicy(0o1000); err == nil {
		t.Fatal("超出 0777 的 umask 应被拒绝")
	}
	if _, err := NewPolicy(-1); err == nil {
		t.Fatal("负 umask 应被拒绝")
	}
	if _, err := p.ModeFor(0o10000); err == nil {
		t.Fatal("非法 mode 应被拒绝")
	}
}

// TestCreateFileIgnoresProcessUmask 是本修复的核心：
// 进程 umask 为 0 时，旧路径（open(0666)）会落成 0666，这里必须按策略落盘。
// 测试不改进程 umask（改它会影响同进程其它测试），而是对 umask 0 / 022 /
// 027 / 077 / 777 五档验证创建结果与策略逐位相等。
func TestCreateFileIgnoresProcessUmask(t *testing.T) {
	for _, um := range []int{0, 0o022, 0o027, 0o077, 0o777} {
		p := MustPolicy(um)
		dir := t.TempDir()
		path := filepath.Join(dir, "a.txt")
		f, err := p.CreateFile(path)
		if err != nil {
			t.Fatalf("umask %#o 创建失败：%v", um, err)
		}
		f.Close()
		st, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != p.FileMode() {
			t.Fatalf("umask %#o：落盘权限 %#o 与策略 %#o 不符", um, st.Mode().Perm(), p.FileMode())
		}
	}
}

func TestCreateFileExclusive(t *testing.T) {
	p := MustPolicy(0o022)
	dir := t.TempDir()
	path := filepath.Join(dir, "x")
	f, err := p.CreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := p.CreateFile(path); !os.IsExist(err) {
		t.Fatalf("重复创建应返回 EEXIST：%v", err)
	}
}

func TestMkdirAllAndFix(t *testing.T) {
	p := MustPolicy(0o022)
	root := t.TempDir()
	deep := filepath.Join(root, "a", "b", "c")
	if err := p.MkdirAll(deep); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(root, "a"), filepath.Join(root, "a", "b"), deep} {
		st, err := os.Lstat(d)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o755 {
			t.Fatalf("%s 权限 %#o 应为 0755", d, st.Mode().Perm())
		}
	}

	f := filepath.Join(deep, "f")
	if err := os.WriteFile(f, []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	// 模拟旧实现落成的 0666（本进程 umask 是 022 时需显式 chmod）。
	if err := os.Chmod(f, 0o666); err != nil {
		t.Fatal(err)
	}
	if !WorldWritable(0o666) {
		t.Fatal("前置条件不成立")
	}
	fixed, err := p.Fix(f)
	if err != nil || !fixed {
		t.Fatalf("应修复 0666：fixed=%v err=%v", fixed, err)
	}
	st, _ := os.Lstat(f)
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("修复后权限 %#o 应为 0644", st.Mode().Perm())
	}
	if fixed, err := p.Fix(f); err != nil || fixed {
		t.Fatalf("已合规不应再写：fixed=%v err=%v", fixed, err)
	}
}

func TestRepairDir(t *testing.T) {
	root := t.TempDir()
	// 1200 个 0666 文件，正是事故现场的形状。
	for i := 0; i < 1200; i++ {
		path := filepath.Join(root, "f"+itoa(i))
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o666); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := AuditDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if rep.WorldWritable != 1200 {
		t.Fatalf("审计应发现 1200 个可写：%d", rep.WorldWritable)
	}
	if rep.Clean() {
		t.Fatal("存在可写文件不应判清洁")
	}

	p := MustPolicy(0o022)
	rep2, err := p.RepairDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if rep2.WorldWritable != 1200 || len(rep2.Fixed) != 1200 {
		t.Fatalf("修复报告不对：before=%d fixed=%d", rep2.WorldWritable, len(rep2.Fixed))
	}
	after, err := AuditDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if after.WorldWritable != 0 || !after.Clean() {
		t.Fatalf("修复后应无可写：%+v", after)
	}
}

func TestRepairDirSkipsSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o666); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("无法建符号链接：%v", err)
	}
	p := MustPolicy(0o022)
	if _, err := p.RepairDir(root); err != nil {
		t.Fatal(err)
	}
	// 目标文件不在扫描集合的普通文件里？它在，且应被修复；链接本身跳过。
	st, err := os.Lstat(target)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("目标文件应被修复：%#o", st.Mode().Perm())
	}
	if lst, err := os.Lstat(link); err != nil || lst.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("链接不应被替换：%v %v", lst, err)
	}
}

// itoa 最小实现，避免为测试引入 strconv 之外的依赖。
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
