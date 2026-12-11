// Command ptraceguard 是“调试附加限制配错”工单的确定性验收回放。
//
// 它在进程内复现并修复整个攻击链路：
//   - 用错误配置（只认同机）重放 1200 次跨用户附加、300 份密钥读取；
//   - 用修复后的默认策略（同有效 UID 或 CAP_SYS_PTRACE，跨 PID 放行）
//     重放同一批流量，断言非授权附加为 0；
//   - 验证同用户不同进程边界上 1200 次附加全部放行、300 次读取一致；
//   - 测量判定延迟（预算 0.02ms）、并发判定一致性与 VmRSS（预算 8MiB）。
//
// 任何一条验收不满足都以非零退出码结束，可供 Makefile、平台验证脚本
// 或评审直接执行：
//
//	go run ./cmd/ptraceguard
//	make accept
package main

import (
	"fmt"
	"os"

	"gosec/internal/ptrace"
)

func main() { os.Exit(run()) }

func run() int {
	rep := ptrace.RunAcceptance(os.Stdout)
	fmt.Println("----------------------------------------------------------------")
	if rep.AllPass() {
		fmt.Println("验收结论：全部通过（ACCEPTANCE PASS）")
		return 0
	}
	fmt.Printf("验收结论：%d 项未通过（ACCEPTANCE FAIL）\n", len(rep.Failed()))
	for _, c := range rep.Failed() {
		fmt.Printf("  - %s：%s\n", c.Name, c.Detail)
	}
	return 1
}
