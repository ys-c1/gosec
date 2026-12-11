// 缓存冲突机制的可观测模型：把每次重启热区域的“页级缓存色”作为坐标，
// 统计 1200 次重启在色类上的浓度。布局完全相同时所有重启命中同一色类
// （浓度 1.0，即题述冲突集固定、冲突缺失放大的根因）；随机化后色类散开。
//
// 这是对硬件缓存冲突机制的确定性量化诊断，不是硬件性能测量；
// 真实启动耗时与内存以 campaign 对子进程的实测为准。
package aslr

import (
	"math"
	"sort"
)

// ColorConcentration 是一组重启布局色坐标的聚集度指标。
type ColorConcentration struct {
	Samples       int              `json:"samples"`
	ColorSets     uint64           `json:"color_sets"`
	UsedColors    int              `json:"used_colors"`     // 实际出现的不同色类数
	MaxColorCount int64            `json:"max_color_count"` // 最拥挤色类上的重启次数
	MaxShare      float64          `json:"max_share"`       // MaxColorCount/Samples
	EntropyBits   float64          `json:"entropy_bits"`    // 色分布香农熵（上界 log2(Sets)）
	TopColors     []ColorCount     `json:"top_colors"`      // 最拥挤的若干色类
	Histogram     map[uint64]int64 `json:"-"`
}

// ColorCount 是某个缓存色类的计数。
type ColorCount struct {
	Color uint64 `json:"color"`
	Count int64  `json:"count"`
}

// ConcentrateColors 统计色坐标序列的聚集度。topN 控制 TopColors 长度。
func ConcentrateColors(colors []uint64, colorSets uint64, topN int) ColorConcentration {
	c := ColorConcentration{Samples: len(colors), ColorSets: colorSets, Histogram: map[uint64]int64{}}
	for _, col := range colors {
		c.Histogram[col%colorSets]++
	}
	c.UsedColors = len(c.Histogram)
	var max int64
	for _, n := range c.Histogram {
		if n > max {
			max = n
		}
		if n > 0 && c.Samples > 0 {
			p := float64(n) / float64(c.Samples)
			c.EntropyBits -= p * math.Log2(p)
		}
	}
	c.MaxColorCount = max
	if c.Samples > 0 {
		c.MaxShare = float64(max) / float64(c.Samples)
	}
	top := make([]ColorCount, 0, len(c.Histogram))
	for col, n := range c.Histogram {
		top = append(top, ColorCount{Color: col, Count: n})
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].Count != top[j].Count {
			return top[i].Count > top[j].Count
		}
		return top[i].Color < top[j].Color
	})
	if topN > 0 && len(top) > topN {
		top = top[:topN]
	}
	c.TopColors = top
	return c
}

// ConflictPressure 把浓度翻译成“冲突压力”判定：
// 若超过 shareThreshold 的重启集中在同一色类（固定布局边界），判定为冲突退化。
// 随机布局在 1200 样本下 MaxShare 通常 < 0.02。
func (c ColorConcentration) ConflictDegenerate(shareThreshold float64) bool {
	return c.Samples > 0 && c.MaxShare >= shareThreshold
}
