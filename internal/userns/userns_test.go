package userns

import "testing"

func TestUserns(t *testing.T) {
	a := Map{Inside: 0, Outside: 1000, Length: 100}
	b := Map{Inside: 50, Outside: 2000, Length: 100}
	if !Valid(a) {
		t.Fatal("合法映射应有效")
	}
	if Valid(Map{Inside: 0, Length: 0}) {
		t.Fatal("长度为 0 应无效")
	}
	if !Overlaps(a, b) {
		t.Fatal("应判重叠")
	}
	if Overlaps(a, Map{Inside: 200, Length: 10}) {
		t.Fatal("不应判重叠")
	}
}
