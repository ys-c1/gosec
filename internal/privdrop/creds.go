// Package privdrop 实现进程降权（privilege dropping）的顺序检查、
// 可执行状态机与残留特权核算。
//
// 事故口径（任务 29007）：旧链路先 setuid 把进程改成普通用户，随后才调用
// setgroups/setgid 改组；setuid 之后进程已不再持有 CAP_SETGID（经典 root→
// 非 root 迁移会清空能力集），改组调用被内核以 EPERM 拒绝，而旧代码吞掉了
// 错误，进程因此一直留在特权辅助组里，组属主为特权组的 300 个机密文件被
// 越权读取 300 次。
//
// 本包把 Linux 降权的真实规则建成确定性模型（Kernel），并给出唯一正确的
// 执行顺序：setgroups → setgid → setuid（改组先于改用户，setuid 最后，
// 因为它是 root/CAP_SETGID 权限的不可逆点）。事故复现、验收测试与量化门禁
// 共用同一套模型口径，不依赖以 root 运行，也不需要外部服务。
package privdrop

import "sort"

// 与 Linux 数值一致的常用身份常量。
const (
	RootUID = 0
	RootGID = 0

	// 事故场景中的业务身份：服务账号 app。
	AppUID = 1000
	AppGID = 1000
	// SecretGroupGID 是保护机密文件的特权辅助组（secret-readers）。
	SecretGroupGID = 1001

	// IncidentFileCount 是事故中被越权读取的机密文件数 / 读取次数。
	IncidentFileCount = 300
)

// Linux 能力名（与 cap 包/内核命名一致，这里只声明降权链路涉及的子集）。
const (
	CapSetGID        = "CAP_SETGID"
	CapSetUID        = "CAP_SETUID"
	CapDACOverride   = "CAP_DAC_OVERRIDE"
	CapDACReadSearch = "CAP_DAC_READ_SEARCH"
	CapChown         = "CAP_CHOWN"
	CapFowner        = "CAP_FOWNER"
	CapKill          = "CAP_KILL"
	CapNetAdmin      = "CAP_NET_ADMIN"
	CapSysAdmin      = "CAP_SYS_ADMIN"
)

// PrivilegedCaps 返回事故初始 root 进程持有的能力集合（降权链路相关的
// 最小真实子集；root 在初始用户命名空间中本就拥有完整能力集）。
func PrivilegedCaps() Caps {
	return Caps{
		CapSetGID:        true,
		CapSetUID:        true,
		CapDACOverride:   true,
		CapDACReadSearch: true,
		CapChown:         true,
		CapFowner:        true,
		CapKill:          true,
		CapNetAdmin:      true,
		CapSysAdmin:      true,
	}
}

// Caps 是进程能力集合：能力名 -> 是否持有。
type Caps map[string]bool

// Has 判断是否持有某能力（nil 集合安全）。
func (c Caps) Has(name string) bool { return c != nil && c[name] }

// Clone 返回能力集合的深拷贝。
func (c Caps) Clone() Caps {
	out := make(Caps, len(c))
	for k, v := range c {
		out[k] = v
	}
	return out
}

// Names 返回排序后的能力名列表，保证观测与指纹确定。
func (c Caps) Names() []string {
	names := make([]string, 0, len(c))
	for name, ok := range c {
		if ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// Creds 是一个进程在某一时刻的凭据快照。
//
// Groups 只表示辅助组（setgroups(2) 的完整替换值）；进程的组归属还包括
// 主 GID（GID 字段），权限裁决时二者取并集。
type Creds struct {
	UID    int
	GID    int
	Groups []int
	Caps   Caps
}

// Clone 返回凭据的深拷贝（含组切片与能力集）。
func (c *Creds) Clone() *Creds {
	if c == nil {
		return nil
	}
	cc := &Creds{UID: c.UID, GID: c.GID}
	if c.Groups != nil {
		cc.Groups = append([]int(nil), c.Groups...)
	}
	if c.Caps != nil {
		cc.Caps = c.Caps.Clone()
	}
	return cc
}

// NormalizeGroups 就地把辅助组排序并去重（不改变组归属集合）。
func (c *Creds) NormalizeGroups() {
	if c == nil || len(c.Groups) == 0 {
		if c != nil {
			c.Groups = nil
		}
		return
	}
	sorted := append([]int(nil), c.Groups...)
	sort.Ints(sorted)
	w := 1
	for i := 1; i < len(sorted); i++ {
		if sorted[i] != sorted[w-1] {
			sorted[w] = sorted[i]
			w++
		}
	}
	c.Groups = sorted[:w]
}

// MemberOf 判断进程是否属于某个组：主 GID 或任一辅助组命中。
func (c Creds) MemberOf(gid int) bool {
	if c.GID == gid {
		return true
	}
	for _, g := range c.Groups {
		if g == gid {
			return true
		}
	}
	return false
}

// GroupSet 返回主组 + 辅助组的去重集合。
func (c Creds) GroupSet() map[int]bool {
	set := make(map[int]bool, len(c.Groups)+1)
	set[c.GID] = true
	for _, g := range c.Groups {
		set[g] = true
	}
	return set
}

// Fingerprint 返回凭据的确定性字符串指纹，供并发启动比对“观测到的降权
// 结果是否一致”。组与能力均排序，相同状态必然得到相同指纹。
func (c Creds) Fingerprint() string {
	groups := append([]int(nil), c.Groups...)
	sort.Ints(groups)
	caps := c.Caps.Names()
	return fingerprint(c.UID, c.GID, groups, caps)
}

// Target 是降权期望到达的身份：目标 UID/主 GID、setgroups 的完整辅助组
// 列表、以及降权后允许保留的能力（安全降权通常为空）。
type Target struct {
	UID      int
	GID      int
	Groups   []int
	KeepCaps []string
}

// Normalized 返回规范化（组排序去重、保留能力排序去重）后的目标副本。
func (t Target) Normalized() Target {
	out := Target{UID: t.UID, GID: t.GID}
	if len(t.Groups) > 0 {
		out.Groups = append([]int(nil), t.Groups...)
		sort.Ints(out.Groups)
		w := 1
		for i := 1; i < len(out.Groups); i++ {
			if out.Groups[i] != out.Groups[w-1] {
				out.Groups[w] = out.Groups[i]
				w++
			}
		}
		out.Groups = out.Groups[:w]
	}
	if len(t.KeepCaps) > 0 {
		out.KeepCaps = append([]string(nil), t.KeepCaps...)
		sort.Strings(out.KeepCaps)
		w := 1
		for i := 1; i < len(out.KeepCaps); i++ {
			if out.KeepCaps[i] != out.KeepCaps[w-1] {
				out.KeepCaps[w] = out.KeepCaps[i]
				w++
			}
		}
		out.KeepCaps = out.KeepCaps[:w]
	}
	return out
}

// Validate 检查目标身份的基本合法性（ID 非负）。
func (t Target) Validate() error {
	if t.UID < 0 || t.GID < 0 {
		return ErrInvalidTarget
	}
	for _, g := range t.Groups {
		if g < 0 {
			return ErrInvalidTarget
		}
	}
	return nil
}

// Membership 返回目标最终的完整组归属集合（主 GID + 辅助组）。
func (t Target) Membership() map[int]bool {
	set := make(map[int]bool, len(t.Groups)+1)
	set[t.GID] = true
	for _, g := range t.Groups {
		set[g] = true
	}
	return set
}

// AppTarget 是事故场景的标准降权目标：服务账号 app(1000:1000)，
// 辅助组只保留 app 自身组，特权组 1001 必须被 setgroups 替换掉。
func AppTarget() Target {
	return Target{UID: AppUID, GID: AppGID, Groups: []int{AppGID}}
}

// InitialRootCreds 构造事故起点：以 root 运行、主组 root、辅助组里同时有
// app 组与特权机密组 secret-readers(1001)，并持有完整降权相关能力。
func InitialRootCreds() *Creds {
	c := &Creds{
		UID:    RootUID,
		GID:    RootGID,
		Groups: []int{RootGID, AppGID, SecretGroupGID},
		Caps:   PrivilegedCaps(),
	}
	c.NormalizeGroups()
	return c
}
