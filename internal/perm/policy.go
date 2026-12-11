package perm

import (
	"fmt"
	"os"
	"path/filepath"
)

// Policy 是一套显式权限策略。
//
// Umask 是策略里唯一决定“新文件应得什么权限”的输入，与进程当前的 umask
// 无关——进程 umask 只是内核在 open(2) 时的一次性建议值，可能被任何库
// 或并发线程改掉，不能作为策略来源。
type Policy struct {
	Umask int
}

// NewPolicy 创建策略；umask 非法时返回错误而不是静默降级。
func NewPolicy(umask int) (Policy, error) {
	if !ValidUmask(umask) {
		return Policy{}, fmt.Errorf("perm: 非法 umask %#o", umask)
	}
	return Policy{Umask: umask}, nil
}

// MustPolicy 同 NewPolicy，非法值 panic，用于包级默认策略初始化。
func MustPolicy(umask int) Policy {
	p, err := NewPolicy(umask)
	if err != nil {
		panic(err)
	}
	return p
}

// Default 返回部署默认策略（umask 022）。
func Default() Policy { return Policy{Umask: DefaultUmask} }

// FileMode 返回策略下新建普通文件应得的权限。
func (p Policy) FileMode() os.FileMode { return os.FileMode(Apply(FileBase, p.Umask)) }

// DirMode 返回策略下新建目录应得的权限。
func (p Policy) DirMode() os.FileMode { return os.FileMode(Apply(DirBase, p.Umask)) }

// ModeFor 返回策略下任意基准权限 mode 应得的结果。
func (p Policy) ModeFor(mode int) (os.FileMode, error) {
	if !ValidMode(mode) {
		return 0, fmt.Errorf("perm: 非法 mode %#o", mode)
	}
	return os.FileMode(Apply(mode, p.Umask)), nil
}

// CreateFile 用策略计算出的权限创建文件。
//
// open(2) 直接传入策略值本身（例如 0644），内核只会在此基础上按进程 umask
// 收紧，绝不会放宽——创建瞬间就不可能是所有人可写。随后 chmod 到策略值，
// 把“进程 umask 比策略更严”的环境也拉回确定的终态。两次操作的权限都
// 不大于策略值，因此不存在放宽窗口。
func (p Policy) CreateFile(path string) (*os.File, error) {
	want := p.FileMode()
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, want)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(want); err != nil {
		name := f.Name()
		f.Close()
		os.Remove(name)
		return nil, err
	}
	return f, nil
}

// Mkdir 用策略计算出的权限创建单层目录。理由同 CreateFile。
func (p Policy) Mkdir(path string) error {
	want := p.DirMode()
	if err := os.Mkdir(path, want); err != nil {
		return err
	}
	if err := os.Chmod(path, want); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

// MkdirAll 创建目录树，每一层新建的目录都按策略钉死权限。
//
// 只处理本次创建出来的目录：已存在的祖先一律不动——它们可能属于系统
// 或其它组件，对 /tmp、$HOME 之类路径无差别 chmod 是越界修改。
func (p Policy) MkdirAll(path string) error {
	clean := filepath.Clean(path)
	abs, err := filepath.Abs(clean)
	if err != nil {
		return err
	}
	// 找到最深的已存在祖先，从它下面开始逐层创建。
	cur := abs
	var missing []string
	for {
		_, err := os.Lstat(cur)
		if err == nil {
			break
		}
		if !os.IsNotExist(err) {
			return err
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			return err
		}
		cur = parent
	}
	// missing 是自深向浅排列，倒序创建。
	if len(missing) == 0 {
		st, err := os.Lstat(abs)
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return fmt.Errorf("perm: %s 已存在且不是目录", abs)
		}
		return nil
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := p.Mkdir(missing[i]); err != nil {
			return err
		}
	}
	return nil
}

// Entry 是一次扫描结果。
type Entry struct {
	Path          string
	Mode          os.FileMode
	WorldWritable bool
}

// Report 是一次目录审计/修复的汇总。
type Report struct {
	Dir           string
	Total         int      // 扫描到的普通文件与目录数
	WorldWritable int      // 修复前所有人可写的条目数（验收项）
	Fixed         []Entry  // 实际被 chmod 的条目
	Errors        []string // 扫描/修复过程中的错误
}

// Clean 报告是否达到验收线：所有人可写为 0 且无错误。
func (r Report) Clean() bool { return r.WorldWritable == 0 && len(r.Errors) == 0 }

// Fix 把已存在文件/目录的权限收敛到策略值，返回是否发生了修改。
//
// 只处理普通文件与目录，符号链接一律跳过（chmod 会跟随链接改到目标上，
// 这里不做越界修改）。已是正确权限时不做系统调用。
func (p Policy) Fix(path string) (bool, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	var want os.FileMode
	switch {
	case st.Mode().IsDir():
		want = p.DirMode()
	case st.Mode().IsRegular():
		want = p.FileMode()
	default:
		return false, nil
	}
	if st.Mode().Perm() == want {
		return false, nil
	}
	if err := os.Chmod(path, want); err != nil {
		return false, err
	}
	return true, nil
}

// AuditDir 非递归扫描目录下的一层条目，统计所有人可写。
func AuditDir(dir string) (Report, error) {
	rep := Report{Dir: dir}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return rep, err
	}
	for _, de := range entries {
		path := filepath.Join(dir, de.Name())
		st, err := os.Lstat(path)
		if err != nil {
			rep.Errors = append(rep.Errors, path+": "+err.Error())
			continue
		}
		if !st.Mode().IsRegular() && !st.Mode().IsDir() {
			continue
		}
		rep.Total++
		if WorldWritable(int(st.Mode().Perm())) {
			rep.WorldWritable++
		}
	}
	return rep, nil
}

// RepairDir 扫描目录并按策略修复权限，返回修复前的统计与实际修复项。
//
// 并发安全：修复只依赖每个条目的当前 inode 状态，chmod 是幂等的原子
// 元数据操作；并发修复同一路径最多多一次无效果的 chmod。与创建并发时
// 也不会退化——修复只会把权限收敛到策略值，不会放宽。
func (p Policy) RepairDir(dir string) (Report, error) {
	rep, err := AuditDir(dir)
	if err != nil {
		return rep, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return rep, err
	}
	for _, de := range entries {
		path := filepath.Join(dir, de.Name())
		st, err := os.Lstat(path)
		if err != nil {
			continue // AuditDir 已记录
		}
		if !st.Mode().IsRegular() && !st.Mode().IsDir() {
			continue
		}
		before := st.Mode().Perm()
		fixed, err := p.Fix(path)
		if err != nil {
			rep.Errors = append(rep.Errors, path+": "+err.Error())
			continue
		}
		if fixed {
			rep.Fixed = append(rep.Fixed, Entry{Path: path, Mode: before, WorldWritable: WorldWritable(int(before))})
		}
	}
	return rep, nil
}
