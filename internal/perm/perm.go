// Package perm 做文件权限与 umask 计算。
package perm

// Apply 返回应用 umask 后的权限。
func Apply(mode, umask int) int {
	if mode < 0 || umask < 0 {
		return 0
	}
	return mode &^ umask
}

// WorldWritable 判断是否对所有人可写。
func WorldWritable(mode int) bool { return mode&0o002 != 0 }

// SetuidBit 判断是否置了设置位。
func SetuidBit(mode int) bool { return mode&0o4000 != 0 }
