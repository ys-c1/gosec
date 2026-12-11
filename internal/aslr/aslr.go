// Package aslr 做地址随机化强度评估。
package aslr

// Level 是随机化档位。
type Level struct {
	Name  string
	Bits  int
}

// Weak 返回位宽低于阈值的档位名。
func Weak(ls []Level, minBits int) []string {
	var out []string
	for _, l := range ls {
		if l.Bits < minBits {
			out = append(out, l.Name)
		}
	}
	return out
}

// Entropy 返回可用随机位数。
func Entropy(l Level) int {
	if l.Bits < 0 {
		return 0
	}
	return l.Bits
}
