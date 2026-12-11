package memlock

import "testing"

func TestMemlock(t *testing.T) {
	if !Unsafe(Region{Bytes: 100, Swapped: true}) {
		t.Fatal("已换出未锁定应判不安全")
	}
	if Unsafe(Region{Bytes: 100, Locked: true, Swapped: true}) {
		t.Fatal("已锁定不应判不安全")
	}
	if !Lockable(100, 200, 50) {
		t.Fatal("额度够应可锁")
	}
	if Lockable(180, 200, 50) {
		t.Fatal("额度不够不应可锁")
	}
}
