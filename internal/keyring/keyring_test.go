package keyring

import "testing"

func TestKeyring(t *testing.T) {
	ks := []Key{{ID: "a", Version: 1, Expire: 100}, {ID: "b", Version: 2, Expire: 100}}
	if i := Pick(ks, 50); i != 1 {
		t.Fatalf("应选最高版本：%d", i)
	}
	if Pick(ks, 100) != -1 {
		t.Fatal("全部过期应返回 -1")
	}
	if !Expired(Key{}, 0) {
		t.Fatal("无有效期应判过期")
	}
	if !NeedRotate(Key{Expire: 100}, 95, 10) {
		t.Fatal("剩余 5% 应轮换")
	}
}
