//go:build !linux

package privdrop

import "encoding/json"

// RealReport 在非 Linux 平台仅保留探针结构（真实 setgroups/setgid/setuid
// 链路是 Linux 专属）；门禁在这些平台上以 Kernel 模型口径裁决。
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

// ApplyReal 在非 Linux 平台返回“跳过”报告。
func ApplyReal(_ Target) (*RealReport, error) {
	return &RealReport{
		Skipped: true,
		Pass:    true,
		Reason:  "非 Linux 平台：真实 syscall 降权路径不适用，由 Kernel 模型裁决",
	}, ErrRealRequiresRoot
}

// RealProbeJSON 输出跳过状态的单行 JSON。
func RealProbeJSON() ([]byte, error) {
	return json.Marshal(&RealReport{
		Skipped: true,
		Pass:    true,
		Reason:  "非 Linux 平台：真实 syscall 探针跳过",
	})
}
