package token

import "testing"

func TestToken(t *testing.T) {
	if !Valid(Token{ID: "a", Expire: 100}, 50) {
		t.Fatal("有效期内应可用")
	}
	if Valid(Token{ID: "a", Expire: 100, Revoked: true}, 50) {
		t.Fatal("已吊销不可用")
	}
	if Valid(Token{ID: "a", Expire: 100}, 100) {
		t.Fatal("到期不可用")
	}
	ts := []Token{{ID: "a", Expire: 100}, {ID: "b", Expire: 10}}
	if Purge(ts, 50) != 1 {
		t.Fatalf("应清理 1 个：%d", Purge(ts, 50))
	}
}
