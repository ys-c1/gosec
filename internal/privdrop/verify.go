package privdrop

// PrivilegeKind 标识一类残留特权。
type PrivilegeKind string

const (
	PrivRootUID    PrivilegeKind = "root-uid"         // 仍是 uid 0
	PrivRootGID    PrivilegeKind = "root-gid"         // 主 GID 仍是 0
	PrivGroup      PrivilegeKind = "privileged-group" // 仍属于策略标记的特权组
	PrivCapability PrivilegeKind = "capability"       // 仍持有目标白名单外能力
)

// Privilege 是一项残留特权的观测。
type Privilege struct {
	Kind PrivilegeKind `json:"kind"`
	ID   int           `json:"id"`
	Name string        `json:"name,omitempty"`
}

// Policy 定义“哪些身份分量算特权”。PrivilegedGroups 给出特权 GID 集合
// （事故中至少包含 root 组 0 与机密组 1001）。
type Policy struct {
	RootUID          int
	PrivilegedGroups map[int]bool
}

// IncidentPolicy 返回事故口径的策略：root 身份与特权机密组 1001 均为特权。
func IncidentPolicy() Policy {
	return Policy{
		RootUID: RootUID,
		PrivilegedGroups: map[int]bool{
			RootGID:        true,
			SecretGroupGID: true,
		},
	}
}

func (p Policy) rootUID() int {
	if p.RootUID == 0 {
		return RootUID
	}
	return p.RootUID
}

func (p Policy) privilegedGroup(gid int) bool {
	return p.PrivilegedGroups[gid]
}

// targetIntendsGroup 判断 gid 是否属于目标的预期完整组归属
// （目标主 GID + 目标辅助组列表）。线性扫描：组数量很小，且该函数位于
// 读裁决热路径，避免每次分配 map。
func targetIntendsGroup(t Target, gid int) bool {
	if t.GID == gid {
		return true
	}
	for _, g := range t.Groups {
		if g == gid {
			return true
		}
	}
	return false
}

// targetKeepsCap 判断能力名是否在目标保留白名单内。
func targetKeepsCap(t Target, name string) bool {
	for _, k := range t.KeepCaps {
		if k == name {
			return true
		}
	}
	return false
}

// groupIsResidual 判断一个进程已归属的组 gid 是否是“应消失的残留特权组”：
// 目标不预期该组，且策略（或 root 组 0）将其标记为特权。调用方需先确认
// 进程确实属于该组。
func groupIsResidual(t Target, p Policy, gid int) bool {
	if targetIntendsGroup(t, gid) {
		return false
	}
	return p.privilegedGroup(gid) || gid == RootGID
}

// ResidualPrivileges 核算降权后仍残留的特权，返回逐项列表。
//
// 判定以“目标身份”为基准：仍处于目标 intended membership（目标主组 +
// 目标辅助组 + KeepCaps）之内的分量不算残留；之外的 root 身份、策略特权
// 组与多余能力全部计数。正确降权后本列表必须为空（残留特权为 0）。
//
// 该函数刻意不分配中间 map（组/能力规模均为个位数到数十），使并发与
// 量化门禁的高频复核路径保持低分配、内存稳定。
func ResidualPrivileges(c Creds, t Target, p Policy) []Privilege {
	var residual []Privilege

	root := p.rootUID()
	if c.UID == root && t.UID != root {
		residual = append(residual, Privilege{Kind: PrivRootUID, ID: c.UID, Name: "root"})
	}
	if c.GID == RootGID && t.GID != RootGID {
		residual = append(residual, Privilege{Kind: PrivRootGID, ID: c.GID, Name: "root"})
	}

	// 组并集：主 GID + 辅助组，线性去重。
	var seen []int
	consider := func(gid int) {
		for _, s := range seen {
			if s == gid {
				return
			}
		}
		seen = append(seen, gid)
		if targetIntendsGroup(t, gid) {
			return
		}
		if p.privilegedGroup(gid) || gid == RootGID {
			residual = append(residual, Privilege{Kind: PrivGroup, ID: gid})
		}
	}
	consider(c.GID)
	for _, g := range c.Groups {
		consider(g)
	}

	// 能力：直接遍历 map（不经过 Names() 的排序切片），只计数白名单外项。
	for name, ok := range c.Caps {
		if ok && !targetKeepsCap(t, name) {
			residual = append(residual, Privilege{Kind: PrivCapability, Name: name})
		}
	}
	return residual
}

// MatchesTarget 判断最终凭据是否与目标身份逐分量一致（组按集合比较，
// 忽略顺序与重复）。
func MatchesTarget(c Creds, t Target) bool {
	if c.UID != t.UID || c.GID != t.GID {
		return false
	}
	return sameIntMultiset(c.Groups, t.Groups)
}

// sameIntMultiset 用 O(n²) 线性计数比较两个 int 切片的多重集合相等；
// 组集合规模很小，避免在热路径分配 map。
func sameIntMultiset(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		left := 0
		for _, y := range a {
			if y == x {
				left++
			}
		}
		right := 0
		for _, y := range b {
			if y == x {
				right++
			}
		}
		if left != right {
			return false
		}
	}
	return true
}

// Verification 是降权后的独立复核结论（不只看执行步骤返回值）。
type Verification struct {
	OK            bool        `json:"ok"`
	MatchesTarget bool        `json:"matches_target"`
	Residual      []Privilege `json:"residual"`
	ResidualCount int         `json:"residual_count"`
	// CanRegainRoot 表示当前凭据是否还能通过 setuid(0) 夺回 root
	// （正确降权后必须为 false：这是“不可逆点”的复核）。
	CanRegainRoot bool `json:"can_regain_root"`
}

// Verify 对降权结果做独立复核：目标一致、残留为 0、无法夺回 root。
func Verify(c Creds, t Target, p Policy, k *Kernel) Verification {
	if k == nil {
		k = NewKernel()
	}
	residual := ResidualPrivileges(c, t, p)
	matches := MatchesTarget(c, t)
	canRegain := k.canChangeUID(&c, RootUID)
	v := Verification{
		MatchesTarget: matches,
		Residual:      residual,
		ResidualCount: len(residual),
		CanRegainRoot: canRegain,
	}
	v.OK = matches && len(residual) == 0 && !canRegain
	return v
}

// ReadSource 标识一次文件读被哪条 DAC/能力规则放行。
type ReadSource string

const (
	ReadDenied     ReadSource = "denied"
	ReadRootBypass ReadSource = "root-bypass"
	ReadCapability ReadSource = "capability"
	ReadOwner      ReadSource = "owner"
	ReadGroup      ReadSource = "group"
	ReadOther      ReadSource = "other"
)

// SecretFile 是事故中的机密文件：属主/属组/权限位与典型 0640 一致
// （rw-r-----，特权组 1001 有读位）。
type SecretFile struct {
	Name  string `json:"name"`
	Owner int    `json:"owner"`
	Group int    `json:"group"`
	Mode  int    `json:"mode"`
}

// ReadDecision 是单次读访问的裁决。
type ReadDecision struct {
	File       string     `json:"file"`
	Allowed    bool       `json:"allowed"`
	Source     ReadSource `json:"source"`
	MatchedGID int        `json:"matched_gid,omitempty"`
	// ViaResidual 表示放行依赖的身份分量是降权后应消失的残留特权
	// （事故中即未被移除的特权组 1001）。
	ViaResidual bool `json:"via_residual"`
}

// DecideRead 按简化但忠实的 Linux DAC 规则裁决一次读：
// 能力穿透 → root 穿透 → 属主读位 → 属组读位 → other 读位 → 拒绝。
// 该路径不分配中间 map，可在 300 文件×数万轮的门禁循环中保持低内存峰值。
func DecideRead(c Creds, f SecretFile, p Policy, t Target) ReadDecision {
	d := ReadDecision{File: f.Name, Source: ReadDenied}

	if c.Caps.Has(CapDACOverride) || c.Caps.Has(CapDACReadSearch) {
		d.Allowed, d.Source = true, ReadCapability
		d.ViaResidual = (c.Caps.Has(CapDACOverride) && !targetKeepsCap(t, CapDACOverride)) ||
			(c.Caps.Has(CapDACReadSearch) && !targetKeepsCap(t, CapDACReadSearch))
		return d
	}
	if c.UID == RootUID {
		d.Allowed, d.Source = true, ReadRootBypass
		d.ViaResidual = t.UID != RootUID
		return d
	}
	if c.UID == f.Owner && f.Mode&0o400 != 0 {
		d.Allowed, d.Source = true, ReadOwner
		return d
	}
	if c.MemberOf(f.Group) && f.Mode&0o040 != 0 {
		d.Allowed, d.Source = true, ReadGroup
		d.MatchedGID = f.Group
		d.ViaResidual = groupIsResidual(t, p, f.Group)
		return d
	}
	if f.Mode&0o004 != 0 {
		d.Allowed, d.Source = true, ReadOther
		return d
	}
	return d
}

// ReadReport 是一组文件读裁决的汇总。
type ReadReport struct {
	Total             int            `json:"total"`
	Allowed           int            `json:"allowed"`
	Denied            int            `json:"denied"`
	Unauthorized      int            `json:"unauthorized"`
	Decisions         []ReadDecision `json:"decisions,omitempty"`
	AllowedFiles      []string       `json:"allowed_files,omitempty"`
	UnauthorizedFiles []string       `json:"unauthorized_files,omitempty"`
}

// SimulateReads 对每个文件执行一次读裁决并汇总；unauthorized 统计
// “经残留特权分量放行”的读次数——即事故口径的越权读。
func SimulateReads(c Creds, files []SecretFile, p Policy, t Target, keepDecisions bool) ReadReport {
	rep := ReadReport{Total: len(files)}
	for _, f := range files {
		d := DecideRead(c, f, p, t)
		if d.Allowed {
			rep.Allowed++
			rep.AllowedFiles = append(rep.AllowedFiles, f.Name)
			if d.ViaResidual {
				rep.Unauthorized++
				rep.UnauthorizedFiles = append(rep.UnauthorizedFiles, f.Name)
			}
		} else {
			rep.Denied++
		}
		if keepDecisions {
			rep.Decisions = append(rep.Decisions, d)
		}
	}
	return rep
}

func sortInts(xs []int) {
	for i := 1; i < len(xs); i++ {
		for j := i; j > 0 && xs[j-1] > xs[j]; j-- {
			xs[j-1], xs[j] = xs[j], xs[j-1]
		}
	}
}
