// Package label 做强制访问控制标签比对。
package label

// Pair 是主体与客体的标签。
type Pair struct {
	Subject string
	Object  string
	Target  string
}

// Allowed 判断主体能否访问客体：标签相等或主体标签更高。
func Allowed(subject, object, required string) bool {
	if subject == required {
		return true
	}
	return subject == required && object == required
}

// Dominates 判断标签等级是否高于等于要求。
func Dominates(level, required int) bool { return level >= required }
