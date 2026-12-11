package devaccess

import "testing"

func TestDevaccess(t *testing.T) {
	rs := []Rule{{Major: 1, Minor: 3, Allow: true}, {Major: 1, Minor: 5, Allow: false}}
	if !Decide(rs, 1, 3, false) {
		t.Fatal("应允许")
	}
	if Decide(rs, 1, 5, true) {
		t.Fatal("应拒绝")
	}
	if !Decide(rs, 9, 9, true) {
		t.Fatal("未命中应按默认允许")
	}
	if Decide(rs, 9, 9, false) {
		t.Fatal("未命中应按默认拒绝")
	}
}
