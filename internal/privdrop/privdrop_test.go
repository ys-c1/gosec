package privdrop

import "testing"

func TestPrivdrop(t *testing.T) {
	if !Ordered([]string{"setgroups", "setuid"}) {
		t.Fatal("先组后用户应正确")
	}
	if Ordered([]string{"setuid", "setgroups"}) {
		t.Fatal("顺序颠倒应不正确")
	}
	if Ordered([]string{"setuid"}) {
		t.Fatal("缺步骤应不正确")
	}
	if !Allowed(0, 0) {
		t.Fatal("root 应判特权")
	}
	if Allowed(1000, 0) {
		t.Fatal("普通用户不应判特权")
	}
}
