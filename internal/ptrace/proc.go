package ptrace

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
)

// capSysPtraceBit 是 Linux capability 编号 CAP_SYS_PTRACE（见
// linux/capability.h），用于解析 /proc/<pid>/status 的 CapEff 位图。
const capSysPtraceBit = 19

// ParseCapEff 解析 /proc 中的 CapEff 十六进制位图，
// 返回是否持有 CAP_SYS_PTRACE。非法输入返回 false（失败关闭）。
func ParseCapEff(hexBitmap string) bool {
	v, err := strconv.ParseUint(strings.TrimSpace(hexBitmap), 16, 64)
	if err != nil {
		return false
	}
	return v&(1<<capSysPtraceBit) != 0
}

// ParseStatusCreds 从 /proc/<pid>/status 的内容解析进程凭据。
//
//	Uid:   real effective saved fs
//	Gid:   real effective saved fs
//	CapEff: 十六进制能力位图
//
// 判定使用第二列（effective UID/GID）。pid 仅回填到 Creds.PID。
func ParseStatusCreds(data []byte, pid int) (Creds, error) {
	c := Creds{PID: pid}
	var gotUID, gotGID, gotCap bool
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "Uid:":
			if len(fields) < 2 {
				return c, fmt.Errorf("Uid 字段列不足: %q", line)
			}
			uid, err := strconv.Atoi(fields[1])
			if err != nil {
				return c, fmt.Errorf("解析 effective UID 失败: %w", err)
			}
			c.UID = uid
			gotUID = true
		case "Gid:":
			gid, err := strconv.Atoi(fields[1])
			if err != nil {
				return c, fmt.Errorf("解析 effective GID 失败: %w", err)
			}
			c.GID = gid
			gotGID = true
		case "CapEff:":
			c.CapSysPtrace = ParseCapEff(fields[1])
			gotCap = true
		}
	}
	if !gotUID || !gotGID || !gotCap {
		return c, fmt.Errorf("status 缺少 Uid/Gid/CapEff 字段")
	}
	return c, nil
}

// CredsFromPID 读取本机指定进程的真实凭据（只读 /proc）。
// 在非 Linux 或进程不存在时返回错误；纯策略判定本身不依赖它。
func CredsFromPID(pid int) (Creds, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return Creds{}, err
	}
	return ParseStatusCreds(data, pid)
}

// CurrentCreds 返回当前进程的真实凭据，用于把策略模型对到本机身份。
func CurrentCreds() Creds {
	c := Creds{PID: os.Getpid(), UID: os.Geteuid(), GID: os.Getegid()}
	if real, err := CredsFromPID(os.Getpid()); err == nil {
		c.CapSysPtrace = real.CapSysPtrace
	}
	return c
}

// YamaScope 读取本机 Yama ptrace_scope（/proc/sys/kernel/yama/ptrace_scope）。
// 文件不存在（内核未启用 Yama）时 ok=false。
//
//	0 = 经典 UID 凭据规则（同 UID 或 CAP_SYS_PTRACE）
//	1 = 额外要求调用方是目标祖先（多数发行版默认）
//	2 = 仅 CAP_SYS_PTRACE
//	3 = 完全禁止 ptrace
func YamaScope() (scope int, ok bool) {
	data, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope")
	if err != nil {
		return 0, false
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, false
	}
	return v, true
}

// DescribeYamaScope 返回 Yama 档位的中文说明。
func DescribeYamaScope(scope int) string {
	switch scope {
	case 0:
		return "0=经典 UID 凭据规则：同有效 UID 或 CAP_SYS_PTRACE 可附加"
	case 1:
		return "1=Yama 限制：同 UID 且调用方为目标祖先，或 CAP_SYS_PTRACE"
	case 2:
		return "2=仅 CAP_SYS_PTRACE 可附加"
	case 3:
		return "3=完全禁止 ptrace 附加"
	default:
		return fmt.Sprintf("未知档位 %d", scope)
	}
}

// LookupUsername 是 os/user.Lookup 的薄封装，便于报告把 UID 映射成账号名；
// 查询失败时返回空串（仿真 UID 在 /etc/passwd 中本就不存在）。
func LookupUsername(uid int) string {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		return u.Username
	}
	return ""
}
