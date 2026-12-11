// Package cap 管理能力集与提权判定。
//
// 包内有两套表示：
//   - Set：便于阅读与配置的字符串位图（原有接口，语义不变）；
//   - Mask：紧凑的 64 位能力位图，用于启动后零分配、微秒级的能力校验。
//
// 能力命名统一为 Linux capability.h 中名称去掉 CAP_ 前缀后的小写形式，
// 例如 net_admin、sys_time、net_bind_service。解析时也接受 CAP_ 前缀、
// 全大写写法，以及十进制/0x 十六进制编号。
package cap

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Set 是能力位图。
type Set map[string]bool

// Has 判断是否具备某能力。
func (s Set) Has(name string) bool { return s[name] }

// Drop 丢弃能力，返回丢弃个数。
func (s Set) Drop(names []string) int {
	n := 0
	for _, name := range names {
		if s[name] {
			delete(s, name)
			n++
		}
	}
	return n
}

// Subset 判断 a 是否被 b 完全包含。
func Subset(a, b Set) bool {
	for name := range a {
		if !b[name] {
			return false
		}
	}
	return true
}

// Mask 把 Set 转为位图；任一名称无法识别时返回错误，且不修改 s。
func (s Set) Mask() (Mask, error) {
	var m Mask
	for name := range s {
		n, ok := Number(name)
		if !ok {
			return 0, fmt.Errorf("cap: 未知能力 %q", name)
		}
		m = m.With(n)
	}
	return m, nil
}

// MaskSet 把位图展开为 Set。
func MaskSet(m Mask) Set {
	out := make(Set, m.Count())
	for _, n := range m.Numbers() {
		if name, ok := Name(n); ok {
			out[name] = true
		}
	}
	return out
}

// MaskBits 是 Mask 能表示的能力数量上限。
const MaskBits = 64

// Mask 是 64 位能力位图，位 i 表示能力编号 i。
type Mask uint64

// Has 判断是否具备编号 n 的能力。
func (m Mask) Has(n int) bool {
	if n < 0 || n >= MaskBits {
		return false
	}
	return m&(1<<uint(n)) != 0
}

// IsSet 是 Has 的别名，便于从 Set 迁移过来的调用点保持可读。
func (m Mask) IsSet(n int) bool { return m.Has(n) }

// With 返回置位后的位图。
func (m Mask) With(n int) Mask {
	if n < 0 || n >= MaskBits {
		return m
	}
	return m | 1<<uint(n)
}

// Without 返回清位后的位图。
func (m Mask) Without(n int) Mask {
	if n < 0 || n >= MaskBits {
		return m
	}
	return m &^ (1 << uint(n))
}

// Count 返回置位数。
func (m Mask) Count() int {
	n := 0
	for v := uint64(m); v != 0; v &= v - 1 {
		n++
	}
	return n
}

// Subset 判断 m 是否被 allow 完全包含（m 中不存在 allow 之外的能力）。
func (m Mask) Subset(allow Mask) bool { return m&^allow == 0 }

// MaskDiff 返回 m 中有、o 中没有的能力位（m &^ o）。
func (m Mask) MaskDiff(o Mask) Mask { return m &^ o }

// Numbers 返回按编号升序排列的能力编号。
func (m Mask) Numbers() []int {
	out := make([]int, 0, m.Count())
	for n := 0; n < MaskBits; n++ {
		if m.Has(n) {
			out = append(out, n)
		}
	}
	return out
}

// Names 返回按编号升序排列的能力名；超出名称表的编号被忽略。
func (m Mask) Names() []string {
	out := make([]string, 0, m.Count())
	for _, n := range m.Numbers() {
		if name, ok := Name(n); ok {
			out = append(out, name)
		}
	}
	return out
}

// String 返回逗号分隔的能力名；空位图返回 ""。
func (m Mask) String() string { return strings.Join(m.Names(), ",") }

// Hex 返回 0x 前缀的十六进制位图，便于与 /proc/<pid>/status 对照。
func (m Mask) Hex() string { return fmt.Sprintf("0x%x", uint64(m)) }

// Union 返回所有位图的并集。
func Union(ms ...Mask) Mask {
	var out Mask
	for _, m := range ms {
		out |= m
	}
	return out
}

// Parse 解析逗号/空白分隔的能力列表；空串得到空位图。
func Parse(text string) (Mask, error) {
	return FromNames(strings.FieldsFunc(text, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}))
}

// FromNames 解析能力名或编号列表。
func FromNames(names []string) (Mask, error) {
	var m Mask
	for _, raw := range names {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		n, ok := Number(name)
		if !ok {
			return 0, fmt.Errorf("cap: 未知能力 %q", raw)
		}
		m = m.With(n)
	}
	return m, nil
}

// MustParse 与 Parse 相同，但解析失败时 panic，适合常量初始化。
func MustParse(text string) Mask {
	m, err := Parse(text)
	if err != nil {
		panic(err)
	}
	return m
}

// 能力编号表，顺序与 linux/capability.h 一致。
var capNames = [...]string{
	0:  "chown",
	1:  "dac_override",
	2:  "dac_read_search",
	3:  "fowner",
	4:  "fsetid",
	5:  "kill",
	6:  "setgid",
	7:  "setuid",
	8:  "setpcap",
	9:  "linux_immutable",
	10: "net_bind_service",
	11: "net_broadcast",
	12: "net_admin",
	13: "net_raw",
	14: "ipc_lock",
	15: "ipc_owner",
	16: "sys_module",
	17: "sys_rawio",
	18: "sys_chroot",
	19: "sys_ptrace",
	20: "sys_pacct",
	21: "sys_admin",
	22: "sys_boot",
	23: "sys_nice",
	24: "sys_resource",
	25: "sys_time",
	26: "sys_tty_config",
	27: "mknod",
	28: "lease",
	29: "audit_write",
	30: "audit_control",
	31: "setfcap",
	32: "mac_override",
	33: "mac_admin",
	34: "syslog",
	35: "wake_alarm",
	36: "block_suspend",
	37: "audit_read",
	38: "perfmon",
	39: "bpf",
	40: "checkpoint_restore",
}

// Name 返回编号对应的规范能力名。
func Name(n int) (string, bool) {
	if n < 0 || n >= len(capNames) || capNames[n] == "" {
		return "", false
	}
	return capNames[n], true
}

// Number 解析能力名或编号：接受 net_admin、CAP_NET_ADMIN、NET_ADMIN、12、0xc。
func Number(name string) (int, bool) {
	s := strings.TrimSpace(name)
	if s == "" {
		return 0, false
	}
	if v, err := strconv.ParseUint(s, 0, 8); err == nil {
		if v < MaskBits && int(v) < len(capNames) && capNames[v] != "" {
			return int(v), true
		}
		// 已知编号但超出当前名称表（未来内核新增能力）也接受。
		if v < MaskBits {
			return int(v), true
		}
		return 0, false
	}
	s = strings.ToLower(s)
	s = strings.TrimPrefix(s, "cap_")
	for n, canonical := range capNames {
		if canonical == s {
			return n, true
		}
	}
	return 0, false
}

// KnownNames 返回全部已知能力名（按编号升序）。
func KnownNames() []string {
	out := make([]string, 0, len(capNames))
	for _, n := range capNames {
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

// SortNames 对能力名排序，便于稳定输出。
func SortNames(names []string) { sort.Strings(names) }

// Caps 是进程的三组能力位：生效、许可、可继承。
type Caps struct {
	Effective   Mask
	Permitted   Mask
	Inheritable Mask
}

// Union 返回三组能力的并集。
func (c Caps) Union() Mask { return c.Effective | c.Permitted | c.Inheritable }

// Equal 判断两组能力是否完全一致。
func (c Caps) Equal(o Caps) bool {
	return c.Effective == o.Effective && c.Permitted == o.Permitted && c.Inheritable == o.Inheritable
}

// String 便于日志输出。
func (c Caps) String() string {
	return fmt.Sprintf("eff=%s prm=%s inh=%s", c.Effective.Hex(), c.Permitted.Hex(), c.Inheritable.Hex())
}

// Snapshot 是某一时刻的完整能力视图：三组能力、边界集、环境集与
// no_new_privs。
type Snapshot struct {
	Caps
	Bounding   Mask
	Ambient    Mask
	NoNewPrivs bool
}

// Retained 返回进程实际持有、可被利用的能力：eff ∪ prm ∪ inh ∪ ambient。
// 边界集只是“允许重新获得的集合”，不含已持有的能力，故不计入。
func (s Snapshot) Retained() Mask {
	return s.Caps.Union() | s.Ambient
}

// Excess 返回白名单之外仍然持有的能力。
func (s Snapshot) Excess(allow Mask) Mask { return s.Retained() &^ allow }

// BoundingExcess 返回边界集中白名单之外的能力。
func (s Snapshot) BoundingExcess(allow Mask) Mask { return s.Bounding &^ allow }

// StrictExcess 返回白名单之外的所有位，含边界集，用于“启动后只保留
// 白名单能力”的严格判定。
func (s Snapshot) StrictExcess(allow Mask) Mask {
	return s.Excess(allow) | s.BoundingExcess(allow)
}

// Equal 判断两份快照的能力视图是否一致（用于并发启动一致性对比）。
func (s Snapshot) Equal(o Snapshot) bool {
	return s.Caps.Equal(o.Caps) && s.Bounding == o.Bounding &&
		s.Ambient == o.Ambient && s.NoNewPrivs == o.NoNewPrivs
}

// String 便于日志与报告。
func (s Snapshot) String() string {
	return fmt.Sprintf("%s amb=%s bnd=%s nnp=%v",
		s.Caps, s.Ambient.Hex(), s.Bounding.Hex(), s.NoNewPrivs)
}
