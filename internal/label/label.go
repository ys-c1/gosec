// Package label 做强制访问控制标签比对。
package label

// Pair 是主体与客体的标签。
type Pair struct {
	Subject string
	Object  string
	Target  string
}

// Allowed 判断主体能否访问客体：主体标签必须满足要求标签，
// 且主体与客体的归属标签完全相等。归属标签逐字节全量比对，
// 只差最后一位也判为不同属，不做前缀或截断匹配。
func Allowed(subject, object, required string) bool {
	if subject != required {
		return false
	}
	return subject == object
}

// AllowedPair 按 Pair 判定主体能否访问客体，语义同 Allowed。
func AllowedPair(p Pair) bool { return Allowed(p.Subject, p.Object, p.Target) }

// Dominates 判断标签等级是否高于等于要求。
func Dominates(level, required int) bool { return level >= required }
