package privdrop

import "fmt"

// IncidentFiles 生成事故中的 300 个机密文件：属主 root(0)、属组特权组
// secret-readers(1001)、权限 0640（属主读写、属组只读、other 无权限）。
// 这正是“留在特权组里就能读到”的文件布局。
func IncidentFiles() []SecretFile {
	files := make([]SecretFile, IncidentFileCount)
	for i := 0; i < IncidentFileCount; i++ {
		files[i] = SecretFile{
			Name:  fmt.Sprintf("secret-%03d.dat", i),
			Owner: RootUID,
			Group: SecretGroupGID,
			Mode:  0o640,
		}
	}
	return files
}

// SideOutcome 是一条降权链路在同一事故场景下的完整结果。
type SideOutcome struct {
	Label        string       `json:"label"`
	Order        []string     `json:"order"`
	Result       *Result      `json:"result"`
	Verification Verification `json:"verification"`
	Reads        ReadReport   `json:"reads"`
}

// Incident 是“旧顺序 vs 修复顺序”在同一 300 文件场景下的对照口径，
// 测试与量化门禁只通过 RunIncident 取数，杜绝两套模拟分叉。
type Incident struct {
	Files  []SecretFile `json:"-"`
	Policy Policy       `json:"-"`
	Target Target       `json:"target"`
	Legacy SideOutcome  `json:"legacy"`
	Fixed  SideOutcome  `json:"fixed"`
}

// RunIncident 构造全新的初始 root 凭据与 300 个文件，分别跑：
//   - Legacy：先 setuid 再改组、吞掉错误（事故链路）；
//   - Fixed ：setgroups→setgid→setuid 严格顺序、失败即返回（修复链路）。
func RunIncident() *Incident {
	files := IncidentFiles()
	policy := IncidentPolicy()
	target := AppTarget()
	k := NewKernel()

	legacyCreds := InitialRootCreds()
	legacyRes := LegacyUserFirstDrop(legacyCreds, target)
	legacyVerify := Verify(*legacyCreds, target, policy, k)
	legacyReads := SimulateReads(*legacyCreds, files, policy, target, false)

	fixedCreds := InitialRootCreds()
	fixedRes, dropErr := Drop(fixedCreds, target)
	if dropErr != nil {
		// 修复路径在模型中必须成功；这里保留错误信息以便门禁出证。
		if fixedRes == nil {
			fixedRes = &Result{OK: false, Err: dropErr.Error()}
		}
	}
	fixedVerify := Verify(*fixedCreds, target, policy, k)
	fixedReads := SimulateReads(*fixedCreds, files, policy, target, false)

	return &Incident{
		Files:  files,
		Policy: policy,
		Target: target,
		Legacy: SideOutcome{
			Label:        "legacy-user-first",
			Order:        legacyRes.Order,
			Result:       legacyRes,
			Verification: legacyVerify,
			Reads:        legacyReads,
		},
		Fixed: SideOutcome{
			Label:        "fixed-groups-first",
			Order:        CanonicalOrder(),
			Result:       fixedRes,
			Verification: fixedVerify,
			Reads:        fixedReads,
		},
	}
}

// Observation 是一次“并发启动”对降权结果的可比对观测。
type Observation struct {
	LaunchID         int    `json:"launch_id"`
	OK               bool   `json:"ok"`
	Fingerprint      string `json:"fingerprint"`
	UID              int    `json:"uid"`
	GID              int    `json:"gid"`
	Groups           []int  `json:"groups"`
	ResidualCount    int    `json:"residual_count"`
	CanRegainRoot    bool   `json:"can_regain_root"`
	AllowedReads     int    `json:"allowed_reads"`
	DeniedReads      int    `json:"denied_reads"`
	UnauthorizedRead int    `json:"unauthorized_reads"`
}

// ObserveDrop 模拟一次服务进程启动：从相同的初始 root 凭据出发执行修复
// 降权，独立复核并跑完 300 次读裁决，返回确定性观测。每个调用使用独立
// 凭据，不共享可变状态，因此可被任意并发 goroutine 安全调用。
func ObserveDrop(launchID int, target Target, policy Policy, files []SecretFile) Observation {
	c := InitialRootCreds()
	res, err := Drop(c, target)
	obs := Observation{LaunchID: launchID}
	if res != nil {
		obs.OK = res.OK && err == nil
	} else {
		obs.OK = false
	}
	v := Verify(*c, target, policy, NewKernel())
	reads := SimulateReads(*c, files, policy, target, false)
	obs.Fingerprint = c.Fingerprint()
	obs.UID = c.UID
	obs.GID = c.GID
	obs.Groups = append([]int(nil), c.Groups...)
	obs.ResidualCount = v.ResidualCount
	obs.CanRegainRoot = v.CanRegainRoot
	obs.AllowedReads = reads.Allowed
	obs.DeniedReads = reads.Denied
	obs.UnauthorizedRead = reads.Unauthorized
	return obs
}
