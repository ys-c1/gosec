package seccomp

import "testing"

func TestSeccomp(t *testing.T) {
	idx := Index([]Rule{{Call: "read", Allow: true}, {Call: "mount", Allow: false, Errno: 1}})
	if ok, _ := Decide(idx, "read", false); !ok {
		t.Fatal("read 应允许")
	}
	ok, errno := Decide(idx, "mount", true)
	if ok || errno != 1 {
		t.Fatalf("mount 应拒绝并返回 errno：%v %d", ok, errno)
	}
	if ok, _ := Decide(idx, "unknown", true); !ok {
		t.Fatal("未命中应走默认允许")
	}
}
