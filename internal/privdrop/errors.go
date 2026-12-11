package privdrop

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// 降权链路的哨兵错误。模型错误的语义与 Linux errno 对齐：
// ErrPermission 对应 EPERM（无权执行组/用户变更）。
var (
	// ErrPermission 表示内核/模型拒绝了凭据变更（等价 EPERM）。
	ErrPermission = errors.New("privdrop: 权限不足，凭据变更被内核拒绝（EPERM）")
	// ErrInvalidTarget 表示目标 UID/GID/组非法。
	ErrInvalidTarget = errors.New("privdrop: 非法的降权目标身份")
	// ErrInvalidStep 表示执行序列中出现未知步骤。
	ErrInvalidStep = errors.New("privdrop: 未知的降权步骤")
	// ErrNotHalf 表示分组划分不满足“恰好一半”的边界条件。
	ErrNotHalf = errors.New("privdrop: 当前组集合不能恰好平分为保留/撤销两半")
	// ErrRealRequiresRoot 表示真实 syscall 降权路径需要 root（或命名空间内 root）。
	ErrRealRequiresRoot = errors.New("privdrop: 真实降权路径要求进程具备 root/CAP_SETGID")
)

// StepError 记录某一步骤被拒绝时的上下文，支持 errors.Is 穿透到哨兵错误。
type StepError struct {
	Step string
	Err  error
}

func (e *StepError) Error() string {
	return fmt.Sprintf("privdrop: 步骤 %s 失败: %v", e.Step, e.Err)
}

func (e *StepError) Unwrap() error { return e.Err }

// fingerprint 把有序身份分量拼成确定性字符串。
func fingerprint(uid, gid int, groups []int, caps []string) string {
	var b strings.Builder
	b.WriteString("u=")
	b.WriteString(strconv.Itoa(uid))
	b.WriteString(";g=")
	b.WriteString(strconv.Itoa(gid))
	b.WriteString(";gs=")
	for i, g := range groups {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(g))
	}
	b.WriteString(";c=")
	for i, c := range caps {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(c)
	}
	return b.String()
}
