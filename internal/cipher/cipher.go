// Package cipher 做算法强度与密钥轮换评估。
package cipher

// Spec 是算法规格。
type Spec struct {
	Name       string
	KeyBits    int
	Deprecated bool
}

// Weak 返回强度不足的算法名。
func Weak(ss []Spec, minBits int) []string {
	var out []string
	for _, s := range ss {
		if s.Deprecated || s.KeyBits < minBits {
			out = append(out, s.Name)
		}
	}
	return out
}

// Strong 判断单个算法是否达标。
func Strong(s Spec, minBits int) bool {
	return !s.Deprecated && s.KeyBits >= minBits
}
