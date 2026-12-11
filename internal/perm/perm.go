// Package perm 做文件权限与 umask 计算，并提供不受进程 umask 影响的
// 文件/目录创建与权限收敛。
//
// 设计要点：权限在用户态按显式配置的 umask 计算，创建后再用 chmod 把最终
// inode 权限钉死。这样即使进程 umask 是 0、是 077，或被并发修改，落盘权限
// 仍然确定；本包从不调用 syscall.Umask，避免进程级全局状态带来的竞态。
package perm

// 权限位常量。
const (
	// PermBits 是权限位的全集（含 setuid/setgid/sticky）。
	PermBits = 0o7777
	// FileBase 是普通文件的基准权限：与 open(2) 的 0666 一致。
	FileBase = 0o666
	// DirBase 是目录的基准权限：与 mkdir(2) 的 0777 一致。
	DirBase = 0o777
	// DefaultUmask 是部署默认策略，保证文件 0644、目录 0755。
	DefaultUmask = 0o022
)

// Apply 返回应用 umask 后的权限。
//
// 语义与内核一致：结果 = mode &^ umask。负数视为非法输入返回 0；
// umask 为 0 是合法边界（表示不屏蔽任何位），此时返回 mode 本身，
// 绝不能被当作“未设置”而退化成 0 或更紧的权限。
func Apply(mode, umask int) int {
	if mode < 0 || umask < 0 {
		return 0
	}
	return mode &^ umask
}

// ValidMode 判断 mode 是否只含权限位（0..07777）。
func ValidMode(mode int) bool { return mode >= 0 && mode <= PermBits }

// ValidUmask 判断 umask 是否在合法范围（0..0777）。
func ValidUmask(umask int) bool { return umask >= 0 && umask <= 0o777 }

// WorldWritable 判断是否对所有人可写。
func WorldWritable(mode int) bool { return mode&0o002 != 0 }

// SetuidBit 判断是否置了设置位。
func SetuidBit(mode int) bool { return mode&0o4000 != 0 }
