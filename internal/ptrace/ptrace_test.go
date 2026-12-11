package ptrace

import "testing"

func TestPtrace(t *testing.T) {
	if !Permit(Scope{Allowed: true, SameUID: true}) {
		t.Fatal("同用户应允许")
	}
	if !Permit(Scope{Allowed: true, Priv: true}) {
		t.Fatal("特权应允许")
	}
	if Permit(Scope{Allowed: true}) {
		t.Fatal("无权限不应允许")
	}
	if !Denied(Scope{Allowed: false, SameUID: true}) {
		t.Fatal("策略禁止应拒绝")
	}
}
