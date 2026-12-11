// Package entropy 做随机数熵池水位判定。
package entropy

// State 是熵池状态。
type State struct {
	Bits    int
	LowMark int
}

// Sufficient 判断熵是否充足。
func Sufficient(s State) bool {
	if s.LowMark <= 0 {
		return false
	}
	return s.Bits >= s.LowMark
}

// Blocked 判断是否会阻塞读取。
func Blocked(s State) bool { return !Sufficient(s) }
