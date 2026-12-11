package label

import "testing"

func TestLabel(t *testing.T) {
	if !Allowed("s0", "s0", "s0") {
		t.Fatal("同级应允许")
	}
	if Allowed("s1", "s0", "s2") {
		t.Fatal("低等级不应允许")
	}
	if !Dominates(3, 2) {
		t.Fatal("高等级应支配")
	}
	if Dominates(1, 2) {
		t.Fatal("低等级不应支配")
	}
}
