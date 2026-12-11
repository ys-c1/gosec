package audit

import (
	"fmt"
	"testing"
)

// BenchmarkAppend 测量单条同步写入（含 fsync）的稳态吞吐与延迟。
func BenchmarkAppend(b *testing.B) {
	s, err := Open(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.Append(KindFile, fmt.Sprintf("bench-%d", i), "/var/log/syslog", nil); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
}
