// Package privdrop 做降权顺序检查。
package privdrop

// Step 是降权步骤。
type Step struct {
	Name string
	Done bool
}

// Ordered 判断顺序是否为先去组再改用户。
func Ordered(names []string) bool {
	gid, uid := -1, -1
	for i, n := range names {
		switch n {
		case "setgroups":
			gid = i
		case "setuid":
			uid = i
		}
	}
	if gid < 0 || uid < 0 {
		return false
	}
	return gid < uid
}

// Allowed 判断降权后是否仍具特权。
func Allowed(uid, rootUID int) bool { return uid == rootUID }
