// Command gosec-layoutcampaign 驱动真实子进程重启战役：
//
//	随机重启 N 次（默认 1200，每次 CSPRNG 新布局）
//	固定种子边界 N 次（默认 1200，同一 seed 必须逐字节相同）
//	并发启动一波（默认 64 个进程同时起飞，布局互不相同且读回一致）
//
// 产出 artifacts/aslr-campaign.json（全量报告）、aslr-campaign.md（实测摘要）
// 以及三份 JSONL 原始观测。任一验收闸门失败时退出码非 0。
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gosec/internal/aslr"
)

func main() {
	bin := flag.String("bin", "bin/gosec-layout", "gosec-layout 子进程二进制路径")
	n := flag.Int("n", 1200, "随机重启次数")
	fixedN := flag.Int("fixed-n", 1200, "固定种子边界重启次数")
	concN := flag.Int("concurrent-n", 64, "并发启动波进程数")
	concurrency := flag.Int("concurrency", 64, "并发波最大并行度")
	seed := flag.Uint64("seed", aslr.FixedBoundarySeed, "固定种子边界使用的种子（十进制）")
	timeout := flag.Duration("timeout", 10*time.Minute, "整个战役超时")
	outJSON := flag.String("out", "artifacts/aslr-campaign.json", "JSON 报告输出路径")
	outMD := flag.String("md", "artifacts/aslr-campaign.md", "Markdown 摘要输出路径")
	jsonlDir := flag.String("jsonl-dir", "artifacts", "JSONL 原始观测输出目录")
	flag.Parse()

	cfg := aslr.FullConfig{
		Bin:         *bin,
		RandomN:     *n,
		FixedN:      *fixedN,
		ConcurrentN: *concN,
		Concurrency: *concurrency,
		FixedSeed:   *seed,
		Timeout:     *timeout,
		Limits:      aslr.DefaultLimits(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	fmt.Printf("== ASLR 重启战役：bin=%s random=%d fixed=%d concurrent=%d ==\n",
		*bin, *n, *fixedN, *concN)
	full, err := aslr.RunFull(ctx, cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "战役执行失败:", err)
		os.Exit(2)
	}

	if err := aslr.WriteJSON(*outJSON, full); err != nil {
		fmt.Fprintln(os.Stderr, "写 JSON 报告失败:", err)
		os.Exit(2)
	}
	if err := os.WriteFile(*outMD, []byte(aslr.RenderMarkdown(full)), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "写 Markdown 报告失败:", err)
		os.Exit(2)
	}
	if full.Random != nil {
		p := filepath.Join(*jsonlDir, "aslr-observations-random.jsonl")
		if err := aslr.WriteJSONL(p, full.Random.Observations); err != nil {
			fmt.Fprintln(os.Stderr, "写随机 JSONL 失败:", err)
			os.Exit(2)
		}
	}
	if full.Fixed != nil {
		p := filepath.Join(*jsonlDir, "aslr-observations-fixed.jsonl")
		if err := aslr.WriteJSONL(p, full.Fixed.Observations); err != nil {
			fmt.Fprintln(os.Stderr, "写固定 JSONL 失败:", err)
			os.Exit(2)
		}
	}
	if full.Concurrent != nil {
		p := filepath.Join(*jsonlDir, "aslr-observations-concurrent.jsonl")
		if err := aslr.WriteJSONL(p, full.Concurrent.Observations); err != nil {
			fmt.Fprintln(os.Stderr, "写并发 JSONL 失败:", err)
			os.Exit(2)
		}
	}

	printSummary(full)
	if !full.Pass {
		fmt.Fprintln(os.Stderr, "\n战役闸门 FAIL：")
		for _, f := range full.Failures {
			fmt.Fprintln(os.Stderr, "  -", f)
		}
		os.Exit(1)
	}
	fmt.Printf("\n战役闸门 PASS：报告 %s / %s\n", *outJSON, *outMD)
}

func printSummary(f *aslr.FullReport) {
	show := func(name string, p *aslr.PhaseReport) {
		if p == nil {
			return
		}
		fmt.Printf("[%s] 成功 %d/%d 唯一几何键=%d 唯一指纹=%d 一致=%v | 启动 max=%.3fms p99=%.3fms | RSS VmRSSmax=%d HWMmax=%d rusagemax=%dKiB | χ² p=%.3g | 闸门=%v\n",
			name, p.OKLaunches, p.N, p.UniquePlanKeys, p.UniqueFingerprints, p.AllConsistent,
			p.Latency.MaxMS, p.Latency.P99MS, p.RSS.CurrentMaxKB, p.RSS.HWMMaxKB, p.RSS.PeakMaxKB,
			p.Uniform.PValue, p.Gate.Pass)
	}
	show("random-1200   ", f.Random)
	show("fixed-seed    ", f.Fixed)
	show("concurrent    ", f.Concurrent)
}
