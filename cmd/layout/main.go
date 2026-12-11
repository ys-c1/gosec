// Command gosec-layout 是 ASLR 布局随机化验收的“被重启进程”。
//
// 每次启动：解析种子（-seed / GOSEC_LAYOUT_SEED / CSPRNG）→ 生成布局 →
// 采集自身启动耗时与常驻内存 → 向 stdout 输出一行 ChildReport JSON。
// 该进程刻意保持极简（无后台 goroutine、无网络、无重依赖），
// 使 1200 次重启的端到端耗时与 RSS 主要反映布局机制本身。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"gosec/internal/aslr"
)

func main() {
	seedText := flag.String("seed", "", "布局种子：十进制 / 0x十六进制 / random；留空则读 GOSEC_LAYOUT_SEED，再留空用 CSPRNG")
	flag.Parse()

	t0 := time.Now()

	res, err := aslr.ResolveSeed(*seedText)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gosec-layout:", err)
		os.Exit(2)
	}
	mode := "random"
	if res.Mode == aslr.SeedFixed {
		mode = "fixed"
	}
	layout, err := aslr.Generate(res.Seed, mode, aslr.DefaultOptions())
	if err != nil {
		fmt.Fprintln(os.Stderr, "gosec-layout: 生成布局失败:", err)
		os.Exit(2)
	}

	rep := aslr.ChildReport{
		Schema:    aslr.ChildSchema,
		PID:       os.Getpid(),
		StartupNS: time.Since(t0).Nanoseconds(),
		RSSKB:     aslr.CurrentRSSKB(),
		HWMKB:     aslr.HighWaterRSSKB(),
		MaxRSSKB:  aslr.MaxRSSKB(),
		Layout:    *layout,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintln(os.Stderr, "gosec-layout: 输出失败:", err)
		os.Exit(1)
	}
}
