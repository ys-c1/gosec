// Package userns 做用户命名空间（user namespace）的 UID 映射校验与分配。
//
// 一个 Map 与 /proc/<pid>/uid_map 的一行同构：把命名空间内侧（容器内）的
// 连续区间 [Inside, Inside+Length) 按偏移一一映射到父命名空间（宿主侧）的
// [Outside, Outside+Length)。例如 {0, 100000, 65536} 表示容器内 root(uid 0)
// 映射到宿主 uid 100000，容器内 65536 个 UID 全部落到宿主非特权段。
//
// 安全底线（本包要拦住的事故）：
//   - 映射段必须结构合法：长度为正、起点非负、不溢出、不超过 Linux uid_t；
//   - 一个映射表内的各段在【内侧】和【宿主侧】两个方向都不得重叠；
//   - 容器内 root（inside 0）绝不能映射到宿主 root（outside 0），
//     即禁止 {Inside:0, Outside:0, Length>0} 这种恒等映射——它会让容器内
//     的写操作以宿主 root 身份直达宿主文件；
//   - 多个并发启动的容器由 Allocator 在共享宿主 UID 池中互斥分配，
//     各容器拿到的宿主段两两不重叠，观测到的映射表始终一致。
//
// 热路径（Valid / Overlaps / Validate / Table.Resolve）全部是常数或线性于
// 映射段数（uid_map 通常只有寥寥数行）的整数运算，零堆分配，单次检查在
// 纳秒量级，远低于 0.02ms 的验收上限。
package userns

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// MaxUID 是 Linux uid_t 能表示的最大 UID（2^32-1）。
const MaxUID = int64(1<<32 - 1)

// UIDSpace 是 uid_t 的地址空间大小（2^32）；合法半开区间的排他右端不得超过它。
const UIDSpace = int64(1 << 32)

// DefaultOutsideBase 是容器宿主侧映射池的默认起点：100000。
// 它避开宿主 root(0) 与前 10 万个系统保留 UID，是容器运行时常见的
// rootless 映射起点（与 Podman/Docker rootless 的默认段同量级）。
const DefaultOutsideBase = 100000

// DefaultPoolSize 是默认宿主 UID 池容量（1<<20 个 UID）。
const DefaultPoolSize = 1 << 20

// 校验/分配过程中可被调用方用 errors.Is 判定的哨兵错误。
var (
	// ErrBadMap 表示单段映射结构非法（长度、起点、溢出或超出 uid_t）。
	ErrBadMap = errors.New("userns: 非法映射段")
	// ErrRootCoincidence 表示容器内 root 与宿主 root 重合（{0,0,L} 恒等映射）。
	ErrRootCoincidence = errors.New("userns: 容器内 root 映射到了宿主 root(uid 0)")
	// ErrOverlap 表示映射表内两段在同一 ID 空间重叠。
	ErrOverlap = errors.New("userns: 映射区间重叠")
	// ErrEmptyTable 表示映射表为空。
	ErrEmptyTable = errors.New("userns: 映射表为空")
	// ErrNoRoot 表示映射表没有覆盖容器内 uid 0 的 root 段。
	ErrNoRoot = errors.New("userns: 映射表缺少容器 root(inside uid 0) 段")
	// ErrPoolExhausted 表示宿主 UID 池没有足够的连续空间。
	ErrPoolExhausted = errors.New("userns: 宿主 UID 池容量不足")
)

// Map 是一段连续 UID 映射，字段含义与 uid_map 行一一对应：
// Inside  命名空间内侧（容器内）起始 UID；
// Outside 父命名空间侧（宿主侧）起始 UID；
// Length  连续映射的 UID 个数，必须为正。
type Map struct {
	Inside  int
	Outside int
	Length  int
}

// endExclusive 返回半开区间 [start, start+length) 的排他右端（int64，
// 对 int 输入的加法做溢出检查）。length<=0 或加法溢出时 ok=false。
func endExclusive(start, length int) (end int64, ok bool) {
	if start < 0 || length <= 0 {
		return 0, false
	}
	s := int64(start)
	l := int64(length)
	if l > UIDSpace || s > UIDSpace-l { // s+l > UIDSpace 时一定越界
		return 0, false
	}
	return s + l, true
}

// Valid 判断 Map 的【结构】是否合法：长度为正、两侧起点非负、
// 区间右端不溢出且不超过 Linux uid_t 空间。
//
// 注意：结构合法不代表容器场景安全——恒等映射 {0,0,L} 结构上合法，
// 但它正是“容器 root 直达宿主 root”的攻击映射，必须再用 Secure、
// Validate 或 Compile 做安全校验。这样分层是为了让本函数保持为纯粹的
// 格式/区间校验原语（与骨架既有契约一致）。
func Valid(m Map) bool {
	if m.Length <= 0 || m.Inside < 0 || m.Outside < 0 {
		return false
	}
	inEnd, okIn := endExclusive(m.Inside, m.Length)
	if !okIn {
		return false
	}
	outEnd, okOut := endExclusive(m.Outside, m.Length)
	if !okOut {
		return false
	}
	return inEnd <= UIDSpace && outEnd <= UIDSpace
}

// RootCoincidence 报告该段是否让容器 root（inside uid 0）与宿主 root
// （outside uid 0）重合。由于 Inside 非负，只有 Inside==0 的段覆盖
// 容器 root，此时它按偏移 0 映射到 Outside。
func RootCoincidence(m Map) bool {
	return m.Inside == 0 && m.Outside == 0
}

// Secure 是容器隔离场景下单段映射的安全谓词：结构合法且不存在 root 重合。
// 任何要写入容器 uid_map 的段都应先通过 Secure（多段表还要过 Validate）。
func Secure(m Map) bool {
	return Valid(m) && !RootCoincidence(m)
}

// ContainsInside 报告容器内 uid 是否落在该段内侧区间。
func (m Map) ContainsInside(uid int) bool {
	if uid < m.Inside {
		return false
	}
	off := uid - m.Inside
	return off >= 0 && off < m.Length
}

// ContainsOutside 报告宿主侧 uid 是否落在该段外侧区间。
func (m Map) ContainsOutside(uid int) bool {
	if uid < m.Outside {
		return false
	}
	off := uid - m.Outside
	return off >= 0 && off < m.Length
}

// ResolveInside 把容器内 UID 按偏移翻译成宿主侧 UID；不在本段内时 ok=false。
// 调用方应先通过 Valid 保证字段有界，因此 Outside+off 不会溢出。
func (m Map) ResolveInside(insideUID int) (outsideUID int, ok bool) {
	if !m.ContainsInside(insideUID) {
		return 0, false
	}
	return m.Outside + (insideUID - m.Inside), true
}

// Overlaps 判断两个映射的【命名空间内侧】半开区间是否相交。
// 这是骨架既有的几何谓词，保持其签名与语义不变，仅把加法改成溢出安全。
// 半开区间约定下，首尾相接（如 [0,1) 与 [1,2)）不算重叠；Length==1
// 的单点段也按同一套整数比较处理，没有任何边界特例。
func Overlaps(a, b Map) bool {
	aEnd, aOK := endExclusive(a.Inside, a.Length)
	bEnd, bOK := endExclusive(b.Inside, b.Length)
	if !aOK || !bOK {
		// 非法/溢出输入无法构造合法区间；保守按重叠处理，
		// 让上层 Validate 先以 ErrBadMap 拒绝，不会走到这里的结论。
		return true
	}
	return int64(a.Inside) < bEnd && int64(b.Inside) < aEnd
}

// OutsideOverlaps 判断两个映射的【宿主侧】半开区间是否相交。
// 旧实现只检查内侧方向，漏掉了“容器内区间不相交、宿主段却撞在一起”
// 的映射冲突；多容器共享宿主 UID 池时这正是必须拦住的重叠。
func OutsideOverlaps(a, b Map) bool {
	aEnd, aOK := endExclusive(a.Outside, a.Length)
	bEnd, bOK := endExclusive(b.Outside, b.Length)
	if !aOK || !bOK {
		return true
	}
	return int64(a.Outside) < bEnd && int64(b.Outside) < aEnd
}

// Conflict 报告两个映射是否在任意一个 ID 空间冲突（内侧或宿主侧重叠）。
// Validate 与 Allocator 的一致性检查都以它为准。
func Conflict(a, b Map) bool {
	return Overlaps(a, b) || OutsideOverlaps(a, b)
}

// Validate 校验一张 uid_map（多行映射）的完整安全不变量：
//  1. 每一段都结构合法；
//  2. 不存在 {0,0,L} 的 root 恒等重合；
//  3. 任意两段在内侧空间不重叠；
//  4. 任意两段在宿主侧空间不重叠。
//
// 它不要求表中必须有 root 段（解析/审计任意片段时可用）；容器运行时
// 入口请用 Compile，后者额外要求恰好存在一个覆盖 inside 0 的 root 段。
// 成功返回 nil；失败返回可用 errors.Is 判定的哨兵错误并带上下标上下文。
// 热路径零堆分配。
func Validate(maps []Map) error {
	if len(maps) == 0 {
		return ErrEmptyTable
	}
	for i, m := range maps {
		if !Valid(m) {
			return fmt.Errorf("%w: 第 %d 段 %+v（Inside=%d Outside=%d Length=%d）",
				ErrBadMap, i, m, m.Inside, m.Outside, m.Length)
		}
		if RootCoincidence(m) {
			return fmt.Errorf("%w: 第 %d 段 %+v 会让容器 root 直接成为宿主 root",
				ErrRootCoincidence, i, m)
		}
	}
	for i := 0; i < len(maps); i++ {
		for j := i + 1; j < len(maps); j++ {
			if Overlaps(maps[i], maps[j]) {
				return fmt.Errorf("%w: 内侧区间第 %d 段 %s 与第 %d 段 %s 相交",
					ErrOverlap, i, maps[i].String(), j, maps[j].String())
			}
			if OutsideOverlaps(maps[i], maps[j]) {
				return fmt.Errorf("%w: 宿主侧区间第 %d 段 %s 与第 %d 段 %s 相交",
					ErrOverlap, i, maps[i].String(), j, maps[j].String())
			}
		}
	}
	return nil
}

// Table 是一张编译后不可变的容器 uid_map。Compile 会复制入参切片，
// 之后多个 goroutine 可并发调用 Maps/Resolve/Validate，无需加锁。
type Table struct {
	maps []Map
}

// Compile 校验并编译一张容器映射表：除 Validate 的全部不变量外，
// 还要求存在且仅存在一个覆盖容器内 uid 0 的 root 段
// （内侧不重叠保证不可能有两个 Inside==0 的段同时通过校验）。
func Compile(maps []Map) (*Table, error) {
	if err := Validate(maps); err != nil {
		return nil, err
	}
	rootCount := 0
	for _, m := range maps {
		if m.Inside == 0 {
			rootCount++
		}
	}
	if rootCount == 0 {
		return nil, fmt.Errorf("%w: 映射表 %d 段中没有 Inside=0 的 root 段", ErrNoRoot, len(maps))
	}
	cp := make([]Map, len(maps))
	copy(cp, maps)
	return &Table{maps: cp}, nil
}

// MustCompile 与 Compile 相同，但失败时 panic；仅用于常量/测试夹具。
func MustCompile(maps []Map) *Table {
	t, err := Compile(maps)
	if err != nil {
		panic(err)
	}
	return t
}

// Len 返回映射段数。
func (t *Table) Len() int { return len(t.maps) }

// Maps 返回映射表的副本，调用方可自由修改而不影响 Table。
func (t *Table) Maps() []Map {
	out := make([]Map, len(t.maps))
	copy(out, t.maps)
	return out
}

// Root 返回覆盖容器内 uid 0 的 root 段及其是否存在。
func (t *Table) Root() (Map, bool) {
	for _, m := range t.maps {
		if m.Inside == 0 {
			return m, true
		}
	}
	return Map{}, false
}

// RootOutside 返回容器 root（inside 0）被映射到的宿主 UID。
// Compile 成功的表保证该值 != 0。
func (t *Table) RootOutside() int {
	if m, ok := t.Root(); ok {
		if out, ok := m.ResolveInside(0); ok {
			return out
		}
	}
	return -1
}

// Resolve 把容器内 UID 翻译为宿主侧 UID；不在任何段内时 ok=false。
// 段数为 uid_map 的典型量级（个位数），线性扫描且零分配。
func (t *Table) Resolve(insideUID int) (outsideUID int, ok bool) {
	return resolveMaps(t.maps, insideUID)
}

// Validate 对编译后的表重新跑一遍完整校验（结果必然为 nil，
// 保留该方法供热路径基准与运行期自检使用）。
func (t *Table) Validate() error { return Validate(t.maps) }

// resolveMaps 是 Map.ResolveInside 在多段表上的线性版本。
func resolveMaps(maps []Map, insideUID int) (int, bool) {
	for i := range maps {
		if out, ok := maps[i].ResolveInside(insideUID); ok {
			return out, true
		}
	}
	return 0, false
}

// RootMap 返回标准容器 root 映射的确定性构造：
//
//	{Inside: 0, Outside: DefaultOutsideBase(100000), Length: length}
//
// 纯函数、无状态：相同 length 的并发调用永远得到完全相同的 Map，
// 因此“并发启动观测到的映射一致”在纯规划层由它保证。length==1
// 时返回 {0,100000,1}——最小边界段同样是合法且 root 分离的映射。
// 传入非正 length 时返回结构非法的 Map，由 Compile/Validate 拒绝。
func RootMap(length int) Map {
	return Map{Inside: 0, Outside: DefaultOutsideBase, Length: length}
}

// RootMapAt 与 RootMap 相同，但允许指定宿主侧起点 base（base 必须 >=1
// 才能保证 root 不与宿主 root 重合；调用方仍应过 Compile）。
func RootMapAt(length, base int) Map {
	return Map{Inside: 0, Outside: base, Length: length}
}

// String 按 uid_map 行的规范格式输出 "inside outside length"。
func (m Map) String() string {
	return strings.Join([]string{
		strconv.Itoa(m.Inside),
		strconv.Itoa(m.Outside),
		strconv.Itoa(m.Length),
	}, " ")
}

// ParseMapLine 解析一行 uid_map 文本（三个非负整数：inside outside length）。
// 只做语法解析；语义校验（合法性/重叠/root 重合）交给 Validate。
// 空行与 # 开头的注释行返回 ErrEmptyTable 风格的跳过信号由 ParseUIDMap 处理，
// 本函数遇到无法解析的行返回错误。
func ParseMapLine(line string) (Map, error) {
	fields := strings.Fields(line)
	if len(fields) != 3 {
		return Map{}, fmt.Errorf("userns: uid_map 行必须是 3 个整数，得到 %d 列: %q", len(fields), line)
	}
	vals := make([]int, 3)
	for i, f := range fields {
		v, err := strconv.Atoi(f)
		if err != nil {
			return Map{}, fmt.Errorf("userns: uid_map 第 %d 列 %q 不是整数: %w", i+1, f, err)
		}
		vals[i] = v
	}
	return Map{Inside: vals[0], Outside: vals[1], Length: vals[2]}, nil
}

// ParseUIDMap 解析完整的 /proc/<pid>/uid_map 文本：逐行 ParseMapLine，
// 跳过空行和 # 注释。返回的映射未经安全校验，请随后调用 Validate/Compile。
func ParseUIDMap(text string) ([]Map, error) {
	lines := strings.Split(text, "\n")
	maps := make([]Map, 0, len(lines))
	for ln, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m, err := ParseMapLine(line)
		if err != nil {
			return nil, fmt.Errorf("第 %d 行: %w", ln+1, err)
		}
		maps = append(maps, m)
	}
	return maps, nil
}

// FormatUIDMap 把映射表格式化为 uid_map 文本（每行一段，末尾换行）。
func FormatUIDMap(maps []Map) string {
	var b strings.Builder
	for _, m := range maps {
		b.WriteString(m.String())
		b.WriteByte('\n')
	}
	return b.String()
}
