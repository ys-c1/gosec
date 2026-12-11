package cipher

import "testing"

func TestCipher(t *testing.T) {
	ss := []Spec{{"rc4", 128, true}, {"aes128", 128, false}, {"chacha", 256, false}}
	got := Weak(ss, 128)
	if len(got) != 1 || got[0] != "rc4" {
		t.Fatalf("弱算法不对：%v", got)
	}
	if !Strong(ss[1], 128) {
		t.Fatal("aes128 应达标")
	}
	if Strong(ss[0], 64) {
		t.Fatal("已弃用不应达标")
	}
}
