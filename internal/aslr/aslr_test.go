package aslr

import "testing"

func TestAslr(t *testing.T) {
	ls := []Level{{"off", 0}, {"low", 8}, {"full", 28}}
	got := Weak(ls, 20)
	if len(got) != 2 || got[0] != "off" {
		t.Fatalf("弱档位不对：%v", got)
	}
	if Entropy(Level{Bits: -1}) != 0 {
		t.Fatal("负值应返回 0")
	}
	if Entropy(ls[2]) != 28 {
		t.Fatalf("熵应为 28：%d", Entropy(ls[2]))
	}
}
