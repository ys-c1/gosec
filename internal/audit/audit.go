// Package audit 做审计事件序号与遗漏检测。
package audit

// Event 是一条审计事件。
type Event struct {
	Seq  int
	Kind string
}

// Gap 返回首个断号位置，连续返回 -1。
func Gap(es []Event) int {
	for i := 1; i < len(es); i++ {
		if es[i].Seq != es[i-1].Seq+1 {
			return i
		}
	}
	return -1
}

// Count 统计某类事件数量。
func Count(es []Event, kind string) int {
	n := 0
	for _, e := range es {
		if e.Kind == kind {
			n++
		}
	}
	return n
}
