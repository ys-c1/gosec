// Command sec 是能力白名单收敛的示例进程入口。
//
//	gosec demo                    打印 umask 计算结果（原有演示）
//	gosec run [-whitelist ...]    启动时收敛能力，随后常驻服务
//
// run 模式下，进程在启动阶段调用 service.Boot：先丢边界集、再清
// effective/permitted、最后设 no_new_privs，之后每个请求前做一次
// 零分配的能力校验；校验发现越界就拒绝服务，而不是带着特权继续跑。
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"

	"gosec/internal/perm"
	"gosec/internal/service"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: gosec demo | gosec run [-whitelist net_bind_service,net_raw]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "demo":
		fmt.Printf("%o\n", perm.Apply(0o666, 0o022))
	case "run":
		os.Exit(run(os.Args[2:]))
	default:
		fmt.Fprintf(os.Stderr, "未知子命令 %q\n", os.Args[1])
		os.Exit(2)
	}
}

func run(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	whitelist := fs.String("whitelist", "net_bind_service,net_raw", "启动后保留的能力；空串表示不保留任何能力")
	requests := fs.Int("requests", 0, "处理的请求数，0 表示一直运行直到收到 SIGINT/SIGTERM")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	svc, err := service.New(service.Options{
		Config: service.Config{Whitelist: *whitelist, RingCap: 32},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "启动收敛失败：%v\n", err)
		return 1
	}
	printBoot(svc)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	for i := 0; *requests == 0 || i < *requests; i++ {
		if _, err := svc.Handle(service.Request{ID: i}); err != nil {
			fmt.Fprintf(os.Stderr, "请求 %d 被拒绝：%v\n", i, err)
			return 1
		}
		if *requests == 0 {
			select {
			case <-sig:
				printStats(svc)
				return 0
			default:
			}
		}
	}
	printStats(svc)
	return 0
}

func printBoot(svc *service.Service) {
	res := svc.BootResult()
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "startup\tretained=%d no_new_privs=%v\n",
		res.Before.Caps.Union().Count(), res.Before.NoNewPrivs)
	fmt.Fprintf(tw, "whitelist\t%s\n", svc.Allow())
	fmt.Fprintf(tw, "after\teff=%s prm=%s inh=%s amb=%s bnd=%s no_new_privs=%v\n",
		res.After.Caps.Effective, res.After.Caps.Permitted, res.After.Caps.Inheritable,
		res.After.Ambient, res.After.Bounding, res.After.NoNewPrivs)
	fmt.Fprintf(tw, "dropped\tcaps=%d bounding=%d\n",
		len(res.DroppedCaps), len(res.DroppedBounding))
	tw.Flush()
}

func printStats(svc *service.Service) {
	st := svc.Stats()
	fmt.Printf("requests=%d checks=%d passed=%d rejected=%d\n",
		st.Requests, st.Checks, st.Passed, st.Rejected)
	if v := svc.Violations(); len(v) > 0 {
		fmt.Printf("violations=%d last=%s\n", len(v), v[len(v)-1].Excess)
	}
}
