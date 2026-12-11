package authfail

import "testing"

func TestAuthfail(t *testing.T) {
	s := State{Fails: 5, LockedAt: 0}
	if !Lock(s, 5) {
		t.Fatal("达阈值应锁定")
	}
	if Lock(s, 6) {
		t.Fatal("未达阈值不应锁定")
	}
	if !Unlockable(s, 100, 100) {
		t.Fatal("锁定期满应可解锁")
	}
	if Unlockable(s, 10, 100) {
		t.Fatal("锁定期未满不应解锁")
	}
	if Lock(s, 0) {
		t.Fatal("阈值非法不应锁定")
	}
}
