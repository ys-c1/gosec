package aslr

import (
	"fmt"
	"strings"
)

// RenderMarkdown 把完整战役报告渲染成可直接阅读的 Markdown 实测摘要。
func RenderMarkdown(f *FullReport) string {
	var b strings.Builder
	b.WriteString("# ASLR 重启布局战役实测（自动生成）\n\n")
	fmt.Fprintf(&b, "- 生成时间：%s\n", f.GeneratedAt.Format("2006-01-02 15:04:05 MST"))
	fmt.Fprintf(&b, "- 主机：%s %s/%s，%d CPUs，Go %s，hostname=%s\n",
		f.Host.GOOS, f.Host.GOARCH, f.Host.GOARCH, f.Host.CPUs, f.Host.GoVersion, f.Host.Hostname)
	fmt.Fprintf(&b, "- 子进程二进制：`%s`\n", f.Bin)
	fmt.Fprintf(&b, "- 验收阈值：单次启动 ≤ %.0f ms；常驻 RSS ≤ %d KiB（8 MiB）；卡方 p ≥ %g；单桶 |z| ≤ %.0f\n",
		f.Limits.LatencyMS, f.Limits.RSSKB, f.Limits.UniformMinP, f.Limits.UniformMaxZ)
	if f.Pass {
		b.WriteString("\n**总闸门：PASS** —— 六条验收口径全部通过。\n")
	} else {
		b.WriteString("\n**总闸门：FAIL**\n\n失败项：\n")
		for _, fl := range f.Failures {
			fmt.Fprintf(&b, "- %s\n", fl)
		}
	}

	writePhase := func(title string, p *PhaseReport, note string) {
		if p == nil {
			return
		}
		fmt.Fprintf(&b, "\n## %s\n\n%s\n\n", title, note)
		fmt.Fprintf(&b, "- 规模：N=%d，并发度=%d，成功启动 %d/%d，最大在飞进程 %d\n",
			p.N, p.Concurrency, p.OKLaunches, p.N, p.MaxInflight)
		if p.FixedSeed != nil {
			fmt.Fprintf(&b, "- 固定种子：`0x%016x`；唯一指纹数 = **%d**（要求 1），AllIdentical=%v\n",
				*p.FixedSeed, p.UniqueFingerprints, p.AllIdentical)
		} else {
			fmt.Fprintf(&b, "- 唯一几何键 **%d/%d**，唯一指纹 %d/%d，唯一种子 %d/%d，AllDistinct=%v\n",
				p.UniquePlanKeys, p.N, p.UniqueFingerprints, p.N, p.UniqueSeeds, p.N, p.AllDistinct)
		}
		fmt.Fprintf(&b, "- 端到端启动耗时(ms)：min=%.3f p50=%.3f p95=%.3f p99=%.3f max=**%.3f** mean=%.3f（上限 %.1f）\n",
			p.Latency.MinMS, p.Latency.P50MS, p.Latency.P95MS, p.Latency.P99MS, p.Latency.MaxMS, p.Latency.MeanMS, f.Limits.LatencyMS)
		fmt.Fprintf(&b, "- 常驻内存(KiB)：VmRSS max=**%d** mean=%.0f；VmHWM 峰值 max=**%d**；getrusage 旁证 max=%d（闸门上限 %d）\n",
			p.RSS.CurrentMaxKB, p.RSS.CurrentMeanKB, p.RSS.HWMMaxKB, p.RSS.PeakMaxKB, f.Limits.RSSKB)
		fmt.Fprintf(&b, "- 指纹自校验 + 种子重建一致：%v\n", p.AllConsistent)
		if p.RandomSeed && len(p.Buckets) > 0 && p.DistributionGated {
			fmt.Fprintf(&b, "- 32 桶计数：%v\n", p.Buckets)
			u := p.Uniform
			fmt.Fprintf(&b, "- 均匀性（1200 样本卡方闸门）：χ²=%.2f（df=%d），p=%.4g，max|z|=%.2f，桶 min=%d max=%d → OK=%v\n",
				u.ChiSquare, u.DF, u.PValue, u.MaxZ, u.MinCount, u.MaxCount, u.OK)
		} else if p.RandomSeed && len(p.Buckets) > 0 {
			u := p.Uniform
			fmt.Fprintf(&b, "- 32 桶计数（小样本仅描述，不设均匀闸门）：%v；χ²=%.2f p=%.4g，桶 min=%d max=%d\n",
				p.Buckets, u.ChiSquare, u.PValue, u.MinCount, u.MaxCount)
		} else if p.FixedSeed != nil {
			b.WriteString("- 固定种子阶段桶计数必然退化（1200 次全落同一桶），均匀性不适用；该阶段口径是逐字节可复现。\n")
		}
		c := p.Concentration
		fmt.Fprintf(&b, "- 缓存色扩散：使用色类 %d/%d，最拥挤色类计数=%d，MaxShare=%.4f，熵=%.2f bit\n",
			c.UsedColors, c.ColorSets, c.MaxColorCount, c.MaxShare, c.EntropyBits)
		b.WriteString("\n闸门明细：\n\n| 检查 | 结果 | 实测 |\n|---|---|---|\n")
		keys := make([]string, 0, len(p.Gate.Checks))
		for k := range p.Gate.Checks {
			keys = append(keys, k)
		}
		sortStrings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "| `%s` | %v | %s |\n", k, p.Gate.Checks[k], p.Gate.Details[k])
		}
	}

	writePhase("随机重启 1200 次（每次 CSPRNG 新种子）", f.Random,
		"对应验收：布局每次重启不同、1200 次分布均匀、启动 ≤20ms、常驻 ≤8MB。")
	writePhase("固定种子边界 1200 次（同一 seed）", f.Fixed,
		"对应验收：布局种子固定边界上不退化——1200 次重启布局逐字节相同，且耗时/内存闸门不降级。")
	writePhase("并发启动波", f.Concurrent,
		"对应验收：并发观测到的布局互不相同；每条观测都能由种子重建且指纹一致（读到的一致）。")

	b.WriteString("\n## 复现\n\n```bash\nbash scripts/verify_aslr.sh\n# 或只跑战役：\ngo build -ldflags='-s -w' -o bin/gosec-layout ./cmd/layout\ngo run ./cmd/layoutcampaign -bin bin/gosec-layout\n```\n")
	return b.String()
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}
