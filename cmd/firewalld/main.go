// firewalld 是规则转发引擎的验收入口：按题目规模构造 300 条规则与
// 1200 条连接，逐项校验生效数、错容器数、匹配延迟、常驻内存、空表
// 边界与并发计数一致性。任一验收项失败则以非零码退出。
//
// 运行：go run ./cmd/firewalld
package main

import (
	"fmt"
	"os"

	"gosec/internal/firewall"
)

func main() {
	report := firewall.RunAcceptance()
	report.CheckRSS()
	report.Print(os.Stdout)

	for _, c := range report.Checks {
		if !c.OK {
			fmt.Fprintf(os.Stderr, "验收未通过：%s — %s\n", c.Name, c.Detail)
			os.Exit(1)
		}
	}
}
