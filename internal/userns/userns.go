// Package userns 做用户命名空间映射校验。
package userns

// Map 是一段映射。
type Map struct {
	Inside  int
	Outside int
	Length  int
}

// Valid 判断映射是否合法。
func Valid(m Map) bool {
	if m.Length <= 0 || m.Inside < 0 || m.Outside < 0 {
		return false
	}
	return true
}

// Overlaps 判断两个映射是否重叠。
func Overlaps(a, b Map) bool {
	return a.Inside < b.Inside+b.Length && b.Inside < a.Inside+a.Length
}
