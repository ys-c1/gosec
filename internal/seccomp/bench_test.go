package seccomp

import (
	"testing"
)

func benchPolicy(tb testing.TB) *Policy {
	tb.Helper()
	p, err := Compile([]Rule{
		{Call: "mount", Allow: false, Args: []ArgMatch{{Index: 3, Op: OpAnyBits, Value: 0x3000}}},
		{Call: "mount", Allow: true, Args: []ArgMatch{
			{Index: 0, Op: OpLe, Value: 4096},
			{Index: 2, Op: OpEq, Value: 1},
			{Index: 3, Op: OpNoBits, Value: 0x3000},
		}},
		{Call: "read", Allow: true},
	})
	if err != nil {
		tb.Fatal(err)
	}
	return p
}

var benchArgs = []uint64{100, 0, 1, 0, 0}

func BenchmarkPolicyDecide(b *testing.B) {
	p := benchPolicy(b)
	cases := []struct {
		name string
		call string
		args []uint64
	}{
		{"hit-allow", "mount", benchArgs},
		{"hit-deny", "mount", []uint64{100, 0, 1, 0x1000, 0}},
		{"arg-miss", "mount", []uint64{100, 0, 3, 0, 0}},
		{"name-miss", "unknown", nil},
		{"boundary-le", "mount", []uint64{4096, 0, 1, 0, 0}},
	}
	b.ReportAllocs()
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, _ = p.Decide(c.call, c.args)
			}
		})
	}
}

func BenchmarkEnforcerEvaluate(b *testing.B) {
	e := NewEnforcer(benchPolicy(b))
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = e.Decide("mount", benchArgs)
		}
	})
}

func BenchmarkEnforcerCheck(b *testing.B) {
	e := NewEnforcer(benchPolicy(b))
	b.ReportAllocs()
	b.Run("allow", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_ = e.Check("mount", benchArgs)
		}
	})
	b.Run("deny", func(b *testing.B) {
		args := []uint64{100, 0, 1, 0x1000, 0}
		for i := 0; i < b.N; i++ {
			_ = e.Check("mount", args)
		}
	})
}

func BenchmarkCompile(b *testing.B) {
	var rules []Rule
	for c := 0; c < 500; c++ {
		call := "sys_" + string(rune('a'+c%26))
		for j := 0; j < 20; j++ {
			rules = append(rules, Rule{Call: call, Allow: true, Args: []ArgMatch{
				{Index: 0, Op: OpEq, Value: uint64(j)},
				{Index: 1, Op: OpLe, Value: uint64(j * 10)},
			}})
		}
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Compile(rules); err != nil {
			b.Fatal(err)
		}
	}
}
