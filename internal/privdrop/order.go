package privdrop

// 降权步骤名，与骨架 privdrop.Ordered 识别的字符串保持一致。
const (
	StepSetGroups = "setgroups" // setgroups(2)：替换辅助组集合（需要 CAP_SETGID）
	StepSetGID    = "setgid"    // setgid(2)：设置主 GID（需要 CAP_SETGID）
	StepSetUID    = "setuid"    // setuid(2)：设置有效 UID（root/CAP_SETUID，最后执行）
)

// CanonicalOrder 是唯一安全的降权步骤顺序：
//
//	setgroups → setgid → setuid
//
// 改组（辅助组与主组）必须在仍持有特权时完成；setuid 放到最后，因为
// root 降为普通用户后经典能力集被清空，此后再调 setgroups/setgid 会得到
// EPERM——这正是本次 300 次越权读事故的根因。
func CanonicalOrder() []string {
	return []string{StepSetGroups, StepSetGID, StepSetUID}
}

// stepRank 给出规范顺序中的位置；未知步骤返回 -1。
func stepRank(name string) int {
	switch name {
	case StepSetGroups:
		return 0
	case StepSetGID:
		return 1
	case StepSetUID:
		return 2
	default:
		return -1
	}
}

// OrderCorrect 判断给定步骤序列是否满足安全顺序的核心不变量：
//   - 必须包含 setuid（真正的改用户动作）；
//   - 至少包含一个改组步骤（setgroups 或 setgid）；
//   - 所有改组步骤都必须在 setuid 之前完成——setuid 是持有
//     CAP_SETGID 权限的不可逆点，顺序颠倒后改组必然 EPERM。
//
// setgroups 与 setgid 之间的先后不影响安全性（二者都在特权期执行）；
// 推荐规范次序由 CanonicalOrder 精确给出（setgroups→setgid→setuid）。
// 骨架原有的 Ordered(names) 只要求 setgroups 先于 setuid，本函数是其
// 覆盖 setgid 的严格超集语义。只检查已知步骤的首次出现位置。
func OrderCorrect(names []string) bool {
	pos := map[string]int{}
	for i, n := range names {
		if stepRank(n) >= 0 {
			if _, seen := pos[n]; !seen {
				pos[n] = i
			}
		}
	}
	uidPos, hasUID := pos[StepSetUID]
	if !hasUID {
		return false
	}
	groupBefore := false
	if p, ok := pos[StepSetGroups]; ok {
		if p >= uidPos {
			return false
		}
		groupBefore = true
	}
	if p, ok := pos[StepSetGID]; ok {
		if p >= uidPos {
			return false
		}
		groupBefore = true
	}
	return groupBefore
}

// SameOrder 判断实际执行序列是否与规范顺序逐元素一致（忽略空白之外的
// 未知步骤：调用方应只传已知步骤）。
func SameOrder(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}
