package perm

import (
	"strconv"
	"testing"
)

// BenchmarkApply 是“权限计算 0.01ms 以内”的基准线：
// 预算 10000ns/op，实测在 1ns 量级。
func BenchmarkApply(b *testing.B) {
	cases := []struct {
		name  string
		mode  int
		umask int
	}{
		{"file/022", FileBase, 0o022},
		{"file/077", FileBase, 0o077},
		{"file/0", FileBase, 0},
		{"dir/022", DirBase, 0o022},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			um := c.umask
			b.ReportAllocs()
			var sink int
			for i := 0; i < b.N; i++ {
				sink += Apply(c.mode^(i&0o111), um)
			}
			_ = sink
		})
	}
}

// BenchmarkPolicyCreateFile 覆盖完整创建路径（open+chmod+close），
// 用来确认策略计算本身不是瓶颈。
func BenchmarkPolicyCreateFile(b *testing.B) {
	p := MustPolicy(0o022)
	dir := b.TempDir()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f, err := p.CreateFile(dir + "/f-" + strconv.Itoa(i))
		if err != nil {
			b.Fatal(err)
		}
		f.Close()
	}
}
