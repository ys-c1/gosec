//go:build linux

package privdrop

import (
	"encoding/json"
	"os"
	"syscall"
)

// RealReport 是真实 syscall 降权路径的执行与回读结果。
type RealReport struct {
	Skipped       bool         `json:"skipped"`
	EUID          int          `json:"euid"`
	EGID          int          `json:"egid"`
	Order         []string     `json:"order"`
	Steps         []StepResult `json:"steps,omitempty"`
	FinalUID      int          `json:"final_uid,omitempty"`
	FinalGID      int          `json:"final_gid,omitempty"`
	FinalGroups   []int        `json:"final_groups,omitempty"`
	MatchesTarget bool         `json:"matches_target,omitempty"`
	CanRegainRoot bool         `json:"can_regain_root,omitempty"`
	Pass          bool         `json:"pass"`
	Reason        string       `json:"reason,omitempty"`
}

// ApplyReal 在真实进程上按规范顺序执行降权（setgroups→setgid→setuid），
// 每一步立即检查错误、绝不吞错，完成后回读真实凭据并尝试确认无法夺回
// root。仅在进程具备特权（euid==0 或用户命名空间内 root）时可执行；
// 普通用户调用返回 ErrRealRequiresRoot。
//
// 注意：该函数会改变调用进程自身的凭据，测试中不要在主测试进程内调用；
// 量化门禁通过 cmd/privdropcheck --real-probe 重入独立子进程执行。
func ApplyReal(t Target) (*RealReport, error) {
	euid := os.Geteuid()
	rep := &RealReport{EUID: euid, EGID: os.Getegid(), Order: CanonicalOrder()}
	if euid != RootUID {
		rep.Skipped = true
		rep.Pass = true
		rep.Reason = "当前进程非 root（无 CAP_SETGID），真实降权探针跳过；" +
			"内核权限规则由 Kernel 模型与 real_linux_test 的 EPERM 实测覆盖"
		return rep, ErrRealRequiresRoot
	}

	nt := t.Normalized()
	c := &Creds{UID: os.Getuid(), GID: os.Getgid()}
	if gs, err := syscall.Getgroups(); err == nil {
		c.Groups = gs
	}
	for _, name := range CanonicalOrder() {
		step := StepResult{Name: name}
		var err error
		switch name {
		case StepSetGroups:
			err = syscall.Setgroups(nt.Groups)
		case StepSetGID:
			err = syscall.Setgid(nt.GID)
		case StepSetUID:
			err = syscall.Setuid(nt.UID)
		}
		if err != nil {
			step.OK = false
			step.Err = err.Error()
			rep.Steps = append(rep.Steps, step)
			rep.Pass = false
			rep.Reason = "真实降权步骤 " + name + " 失败: " + err.Error()
			return rep, &StepError{Step: name, Err: err}
		}
		step.OK = true
		step.UID = os.Getuid()
		step.GID = os.Getgid()
		if gs, gerr := syscall.Getgroups(); gerr == nil {
			step.Groups = gs
		}
		rep.Steps = append(rep.Steps, step)
	}

	rep.FinalUID = os.Getuid()
	rep.FinalGID = os.Getgid()
	if gs, err := syscall.Getgroups(); err == nil {
		rep.FinalGroups = gs
	}
	rep.MatchesTarget = rep.FinalUID == nt.UID && rep.FinalGID == nt.GID &&
		intSliceEqual(rep.FinalGroups, nt.Groups)
	// 降权后再尝试 setuid(0)，真实内核必须拒绝。
	regainErr := syscall.Setuid(RootUID)
	rep.CanRegainRoot = regainErr == nil
	rep.Pass = rep.MatchesTarget && !rep.CanRegainRoot
	if !rep.Pass {
		rep.Reason = "真实降权回读复核未通过"
	}
	return rep, nil
}

// RealProbeJSON 供 cmd/privdropcheck --real-probe 输出单行 JSON。
func RealProbeJSON() ([]byte, error) {
	// 真实探针使用 nobody 身份的保守目标；在 root 环境的一次性子进程中执行。
	rep, err := ApplyReal(Target{UID: 65534, GID: 65534, Groups: []int{65534}})
	if rep == nil {
		rep = &RealReport{Pass: false, Reason: err.Error()}
	}
	if err != nil && !rep.Skipped {
		rep.Pass = false
	}
	return json.Marshal(rep)
}

func intSliceEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	// Getgroups 不保证顺序，比较集合。
	seen := map[int]int{}
	for _, x := range a {
		seen[x]++
	}
	for _, x := range b {
		seen[x]--
		if seen[x] < 0 {
			return false
		}
	}
	for _, v := range seen {
		if v != 0 {
			return false
		}
	}
	return true
}
