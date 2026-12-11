//go:build linux

package privdrop

import (
	"encoding/json"
	"errors"
	"os"
	"syscall"
	"testing"
)

// TestAcceptance_RealKernelGroupRuleMatchesModel 用真实内核验证事故机制的
// 关键规则：非特权进程（等价于 setuid 降权之后的进程）调用 setgroups
// 必然得到 EPERM。模型 Kernel 对同一身份的裁决必须一致。
//
// 以 root 运行时本测试跳过（root 的 setgroups 合法）；真实 root 降权的
// 端到端回读由 cmd/privdropcheck --real-probe 在独立子进程中完成。
func TestAcceptance_RealKernelGroupRuleMatchesModel(t *testing.T) {
	if os.Geteuid() == RootUID {
		t.Skip("以 root 运行：setgroups 合法，EPERM 规则由非 root 环境与 --real-probe 覆盖")
	}
	err := syscall.Setgroups([]int{os.Getgid()})
	if !errors.Is(err, syscall.EPERM) {
		t.Fatalf("真实内核对非特权 setgroups 应返回 EPERM，实际 %v", err)
	}

	c := &Creds{UID: AppUID, GID: AppGID, Groups: []int{AppGID}, Caps: Caps{}}
	k := NewKernel()
	if err := k.SetGroups(c, []int{AppGID}); !errors.Is(err, ErrPermission) {
		t.Fatalf("Kernel 模型应判 ErrPermission，实际 %v", err)
	}
}

// TestAcceptance_RealProbeJSONNonRoot 验证真实探针在非 root 环境输出
// 跳过且 pass（探针自身不得在主测试进程里执行真实降权）。
func TestAcceptance_RealProbeJSONNonRoot(t *testing.T) {
	if os.Geteuid() == RootUID {
		t.Skip("root 环境下 RealProbeJSON 会真实降权，只能由门禁子进程调用")
	}
	raw, err := RealProbeJSON()
	if err != nil {
		t.Fatalf("RealProbeJSON 不应返回错误: %v", err)
	}
	var rep RealReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("探针 JSON 解析失败: %v", err)
	}
	if !rep.Skipped || !rep.Pass {
		t.Fatalf("非 root 探针应 skipped=true pass=true: %+v", rep)
	}
}
