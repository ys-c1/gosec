package privdrop

// Kernel 是对 Linux 凭据变更规则的确定性模拟。
//
// 它实现 setgroups(2)/setgid(2)/setuid(2) 的权限检查与凭据迁移，使
// “先 setuid 再改组必然 EPERM”的事故机制可以在任意环境（包括以普通
// 用户运行的 CI）中被精确复现和裁决。规则与 Linux 内核一致：
//
//   - setgroups/setgid 需要当前用户命名空间中的 CAP_SETGID；uid 0 持有
//     完整能力，等价于满足；
//   - setuid：特权进程（uid 0 或 CAP_SETUID）可设置任意 UID；非特权
//     进程只能把有效 UID 设为其真实/有效/保存 UID（模型用单一 UID 字段
//     近似三者相等的进程）；
//   - 经典语义下，进程从 uid 0 调用 setuid 降到非 0 时，允许/有效能力集
//     被清空（无文件能力、未设置 securebits keep-caps）。这正是事故中
//     改组步骤在 setuid 之后失去权限的原因。
type Kernel struct {
	// ClearCapsOnUIDDrop 为 true（默认）时，uid 0 -> 非 0 的 setuid
	// 会清空能力集，复现经典 root 降权语义。
	ClearCapsOnUIDDrop bool
}

// NewKernel 返回采用经典 Linux 降权语义的内核模型。
func NewKernel() *Kernel {
	return &Kernel{ClearCapsOnUIDDrop: true}
}

// canChangeGroups 裁决 setgroups 是否被允许。
func (k *Kernel) canChangeGroups(c *Creds) bool {
	return c != nil && (c.UID == RootUID || c.Caps.Has(CapSetGID))
}

// canChangeGID 裁决 setgid 是否被允许。非特权进程只能把主 GID 设为
// 其当前 GID（模型中真实/有效/保存 GID 相同）。
func (k *Kernel) canChangeGID(c *Creds, gid int) bool {
	if c == nil {
		return false
	}
	if c.UID == RootUID || c.Caps.Has(CapSetGID) {
		return true
	}
	return gid == c.GID
}

// canChangeUID 裁决 setuid 是否被允许（不修改状态）。
func (k *Kernel) canChangeUID(c *Creds, uid int) bool {
	if c == nil || uid < 0 {
		return false
	}
	if c.UID == RootUID || c.Caps.Has(CapSetUID) {
		return true
	}
	return uid == c.UID
}

// SetGroups 应用 setgroups(2)：用 gids 完整替换辅助组集合。
func (k *Kernel) SetGroups(c *Creds, gids []int) error {
	if c == nil {
		return ErrInvalidTarget
	}
	for _, g := range gids {
		if g < 0 {
			return &StepError{Step: StepSetGroups, Err: ErrInvalidTarget}
		}
	}
	if !k.canChangeGroups(c) {
		return &StepError{Step: StepSetGroups, Err: ErrPermission}
	}
	c.Groups = append([]int(nil), gids...)
	c.NormalizeGroups()
	return nil
}

// SetGID 应用 setgid(2)。
func (k *Kernel) SetGID(c *Creds, gid int) error {
	if c == nil || gid < 0 {
		return &StepError{Step: StepSetGID, Err: ErrInvalidTarget}
	}
	if !k.canChangeGID(c, gid) {
		return &StepError{Step: StepSetGID, Err: ErrPermission}
	}
	c.GID = gid
	return nil
}

// SetUID 应用 setuid(2)，并在 root -> 非 root 迁移时按经典语义清空能力。
func (k *Kernel) SetUID(c *Creds, uid int) error {
	if c == nil || uid < 0 {
		return &StepError{Step: StepSetUID, Err: ErrInvalidTarget}
	}
	if !k.canChangeUID(c, uid) {
		return &StepError{Step: StepSetUID, Err: ErrPermission}
	}
	wasRoot := c.UID == RootUID
	c.UID = uid
	if wasRoot && uid != RootUID && k.ClearCapsOnUIDDrop {
		c.Caps = Caps{}
	}
	return nil
}

// Apply 按步骤名把目标中的对应值应用到凭据，返回该步骤的错误（如有）。
func (k *Kernel) Apply(c *Creds, name string, t Target) error {
	switch name {
	case StepSetGroups:
		return k.SetGroups(c, t.Groups)
	case StepSetGID:
		return k.SetGID(c, t.GID)
	case StepSetUID:
		return k.SetUID(c, t.UID)
	default:
		return &StepError{Step: name, Err: ErrInvalidStep}
	}
}
