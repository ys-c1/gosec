package entropy

import "testing"

func TestEntropy(t *testing.T) {
	if !Sufficient(State{Bits: 200, LowMark: 128}) {
		t.Fatal("水位之上应充足")
	}
	if Sufficient(State{Bits: 64, LowMark: 128}) {
		t.Fatal("水位之下不应充足")
	}
	if !Blocked(State{Bits: 64, LowMark: 128}) {
		t.Fatal("应判阻塞")
	}
	if Sufficient(State{Bits: 9, LowMark: 0}) {
		t.Fatal("阈值非法不应充足")
	}
}
