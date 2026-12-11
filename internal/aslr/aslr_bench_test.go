package aslr

import "testing"

// BenchmarkGenerate 测量单次布局生成（含 splitmix 放置与 SHA-256 指纹）。
func BenchmarkGenerate(b *testing.B) {
	opts := DefaultOptions()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Generate(uint64(i+1), "fixed", opts); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkGenerateRandom 测量 CSPRNG 种子 + 布局生成的完整随机路径。
func BenchmarkGenerateRandom(b *testing.B) {
	opts := DefaultOptions()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := GenerateRandom(opts); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkChiSquarePValue 测量 p 值计算开销（战役中仅调用数次）。
func BenchmarkChiSquarePValue(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = ChiSquarePValue(42.7+float64(i%100), 31)
	}
}
