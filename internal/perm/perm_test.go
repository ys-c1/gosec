package perm

import "testing"

func TestPerm(t *testing.T) {
	if got := Apply(0o666, 0o022); got != 0o644 {
		t.Fatalf("应为 0644：%o", got)
	}
	if !WorldWritable(0o666) {
		t.Fatal("应判所有人可写")
	}
	if WorldWritable(0o644) {
		t.Fatal("不应判所有人可写")
	}
	if !SetuidBit(0o4755) {
		t.Fatal("应判设置位")
	}
	if Apply(-1, 0) != 0 {
		t.Fatal("非法输入应返回 0")
	}
}
