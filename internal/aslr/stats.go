// 分布验收的统计工具：桶直方图、卡方拟合优度与 p 值。
// p 值由正则化不完全伽马函数计算（Numerical Recipes gser/gcf），
// 不依赖外部模块，保证验收脚本与测试在离线环境可复现。
package aslr

import "math"

// Histogram 把一组坐标按 mod buckets 分桶计数。
func Histogram(values []uint64, buckets int) []int64 {
	if buckets <= 0 {
		return nil
	}
	counts := make([]int64, buckets)
	for _, v := range values {
		counts[v%uint64(buckets)]++
	}
	return counts
}

// ChiSquare 计算卡方统计量 Σ(observed-expected)^2/expected，
// expected = n/k（等概率桶假设）。返回统计量与自由度 k-1。
func ChiSquare(counts []int64) (stat float64, df int, n int64) {
	k := len(counts)
	if k == 0 {
		return 0, 0, 0
	}
	var total int64
	for _, c := range counts {
		total += c
	}
	expected := float64(total) / float64(k)
	var chi float64
	if expected > 0 {
		for _, c := range counts {
			d := float64(c) - expected
			chi += d * d / expected
		}
	}
	return chi, k - 1, total
}

// ChiSquarePValue 返回卡方分布的生存函数 P(X ≥ stat)，df 为自由度。
func ChiSquarePValue(stat float64, df int) float64 {
	if stat <= 0 {
		return 1
	}
	if df <= 0 {
		return math.NaN()
	}
	// 卡方是 Gamma(df/2, 尺度 2)：生存函数 = Q(a=df/2, x=stat/2)。
	return regularizedGammaQ(float64(df)/2, stat/2)
}

// MaxZScore 返回各桶相对二项近似标准差的最大标准化偏差。
func MaxZScore(counts []int64) float64 {
	k := len(counts)
	if k == 0 {
		return 0
	}
	var total int64
	for _, c := range counts {
		total += c
	}
	if total == 0 {
		return 0
	}
	p := 1.0 / float64(k)
	mean := float64(total) * p
	sd := math.Sqrt(float64(total) * p * (1 - p))
	if sd == 0 {
		return 0
	}
	mz := 0.0
	for _, c := range counts {
		z := math.Abs(float64(c)-mean) / sd
		if z > mz {
			mz = z
		}
	}
	return mz
}

// UniformVerdict 是均匀性判定结果。
type UniformVerdict struct {
	OK        bool    `json:"ok"`
	Buckets   int     `json:"buckets"`
	N         int64   `json:"n"`
	ChiSquare float64 `json:"chi_square"`
	DF        int     `json:"df"`
	PValue    float64 `json:"p_value"`
	MaxZ      float64 `json:"max_z"`
	MinCount  int64   `json:"min_count"`
	MaxCount  int64   `json:"max_count"`
	Reason    string  `json:"reason,omitempty"`
}

// AssessUniform 用卡方拟合优度（p >= minP）加最大 z 分数双闸门判定均匀。
// 阈值刻意取得宽松（minP=1e-4、maxZ=5），使真实 CSPRNG 采样在重复运行下
// 不会因统计涨落误报，同时仍能抓住退化（如所有样本落同一桶）。
func AssessUniform(counts []int64, minP float64, maxZ float64) UniformVerdict {
	v := UniformVerdict{Buckets: len(counts)}
	chi, df, n := ChiSquare(counts)
	v.ChiSquare, v.DF, v.N = chi, df, n
	if n == 0 || len(counts) == 0 {
		v.Reason = "无样本"
		return v
	}
	v.PValue = ChiSquarePValue(chi, df)
	v.MaxZ = MaxZScore(counts)
	v.MinCount = counts[0]
	v.MaxCount = counts[0]
	for _, c := range counts[1:] {
		if c < v.MinCount {
			v.MinCount = c
		}
		if c > v.MaxCount {
			v.MaxCount = c
		}
	}
	switch {
	case v.PValue < minP:
		v.Reason = "卡方 p 值低于阈值（分布聚集）"
	case v.MaxZ > maxZ:
		v.Reason = "单桶偏差超过 z 闸门"
	case v.MinCount == 0:
		v.Reason = "存在空桶"
	default:
		v.OK = true
	}
	return v
}

// regularizedGammaQ 返回正则化上不完全伽马函数 Q(a,x) = Γ(a,x)/Γ(a)。
func regularizedGammaQ(a, x float64) float64 {
	if x < 0 || a <= 0 {
		return math.NaN()
	}
	if x < a+1 {
		return 1 - gammaSeries(a, x)
	}
	return gammaContinuedFraction(a, x)
}

// lgamma 只取 math.Lgamma 的对数 Gamma 值（符号位对 a>0 恒为 1）。
func lgamma(a float64) float64 {
	v, _ := math.Lgamma(a)
	return v
}

// gammaSeries 计算下正则化伽马 P(a,x) 的级数展开（Numerical Recipes gser）。
func gammaSeries(a, x float64) float64 {
	if x <= 0 {
		return 0
	}
	const itmax = 1000
	const eps = 3e-14
	ap := a
	del := 1 / a
	sum := del
	for i := 0; i < itmax; i++ {
		ap++
		del *= x / ap
		sum += del
		if math.Abs(del) < math.Abs(sum)*eps {
			break
		}
	}
	return sum * math.Exp(-x+a*math.Log(x)-lgamma(a))
}

// gammaContinuedFraction 计算上正则化伽马 Q(a,x) 的连分式（Numerical Recipes gcf）。
func gammaContinuedFraction(a, x float64) float64 {
	const itmax = 1000
	const eps = 3e-14
	const fpmin = 1e-300
	b := x + 1 - a
	c := 1 / fpmin
	d := 1 / b
	h := d
	for i := 1; i <= itmax; i++ {
		an := -float64(i) * (float64(i) - a)
		b += 2
		d = an*d + b
		if math.Abs(d) < fpmin {
			d = fpmin
		}
		c = b + an/c
		if math.Abs(c) < fpmin {
			c = fpmin
		}
		d = 1 / d
		del := d * c
		h *= del
		if math.Abs(del-1) < eps {
			break
		}
	}
	return math.Exp(-x+a*math.Log(x)-lgamma(a)) * h
}
