package firewall

import "testing"

func TestFirewall(t *testing.T) {
	rs := []Rule{{Port: 80, Proto: "tcp"}, {Port: 22, Proto: "tcp", Drop: true}}
	if Decide(rs, 80, "tcp", true) {
		t.Fatal("80 应放行")
	}
	if !Decide(rs, 22, "tcp", false) {
		t.Fatal("22 应丢弃")
	}
	if !Decide(rs, 443, "tcp", true) {
		t.Fatal("未命中应按默认")
	}
	if Shadows([]Rule{{Port: 80, Proto: "tcp"}, {Port: 80, Proto: "tcp"}}) != 1 {
		t.Fatal("重复规则应计为被遮蔽")
	}
}
