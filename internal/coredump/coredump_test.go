package coredump

import "testing"

func TestCoredump(t *testing.T) {
	p := Policy{Enabled: true, ContainsSecret: true, Path: "/tmp/core"}
	if !Leaks(p) {
		t.Fatal("含敏感数据应判泄露")
	}
	if Safe(p) {
		t.Fatal("泄露时不应判安全")
	}
	if Leaks(Policy{Enabled: false, ContainsSecret: true}) {
		t.Fatal("未启用不应判泄露")
	}
	if !Safe(Policy{Enabled: true}) {
		t.Fatal("无敏感数据应判安全")
	}
}
