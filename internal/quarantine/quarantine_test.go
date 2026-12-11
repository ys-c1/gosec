package quarantine

import "testing"

func TestQuarantine(t *testing.T) {
	it := Item{ID: 1, Silent: true}
	if !ShouldHold(it) {
		t.Fatal("静默且无原因应保持隔离")
	}
	if Releasable(it, true) {
		t.Fatal("隔离中不应恢复")
	}
	ok := Item{ID: 2, Reason: "scanned"}
	if ShouldHold(ok) {
		t.Fatal("有原因不应隔离")
	}
	if !Releasable(ok, true) {
		t.Fatal("批准后应可恢复")
	}
}
