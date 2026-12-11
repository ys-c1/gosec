package cap

import "testing"

func TestCap(t *testing.T) {
	s := Set{"net_admin": true, "sys_time": true}
	if !s.Has("net_admin") {
		t.Fatal("应具备")
	}
	if n := s.Drop([]string{"net_admin", "missing"}); n != 1 {
		t.Fatalf("应丢弃 1 个：%d", n)
	}
	if !Subset(Set{"sys_time": true}, s) {
		t.Fatal("应判子集")
	}
	if Subset(Set{"net_admin": true}, s) {
		t.Fatal("已丢弃不应为子集")
	}
}
