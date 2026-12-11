// Package aslr 的布局引擎：为每次进程重启生成互不相同、均匀分布且可由种子
// 精确复现的用户态内存布局计划（区域基址 / 对齐 / 缓存冲突色）。
//
// 背景：同一进程连续重启且布局完全相同时，启动热路径反复落在同一组虚拟/物理
// 页与同一组缓存集合上，冲突缺失把启动耗时从 ~20ms 放大到 ~200ms。本引擎在
// 每次重启时用 CSPRNG 种子驱动 splitmix64，对“整体 ASLR 滑动 + 各区域独立
// 抖动 + 槽位内随机落点”做随机化，并输出缓存色坐标供分布验收。固定种子时
// 整条生成链确定，布局逐字节可复现（调试/基准边界不退化）。
package aslr

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// SchemaVersion 是布局 JSON 结构版本。
const SchemaVersion = 1

// 布局窗口与粒度常量（均为页对齐）。
const (
	// PageSize 是目标页大小（x86-64 标准 4KiB）。
	PageSize uint64 = 4096

	// WindowBase 是类 PIE 可执行映像所在的规范用户态窗口起点
	// （0x0000_5555_0000_0000 是 Linux x86-64 上 PIE 典型基址附近）。
	WindowBase uint64 = 0x0000_5555_0000_0000

	// WindowBytes 是整个随机布局允许覆盖的窗口大小（2 TiB，仍远低于
	// x86-64 用户态规范地址上界 0x0000_8000_0000_0000 = 128 TiB）。
	WindowBytes uint64 = 2 << 40

	// SlotBytes 是每个区域独占的不相交槽位步长（64 MiB），
	// 保证任意随机抖动下区域之间永不重叠。
	SlotBytes uint64 = 64 << 20

	// SlidePages 是整体布局滑动的随机页数上界（2^28 页 = 1 TiB），
	// 对应 Linux x86-64 mmap/PIE 的 28 位 ASLR 页熵；
	// 2^28 恰好是 ColorSets(2^11) 的整数倍，缓存色取模无偏。
	SlidePages uint64 = 1 << 28

	// JitterPages 是单个区域在其槽位内的前向随机抖动上界（4096 页 = 16 MiB）。
	JitterPages uint64 = 4096

	// ColorSets 是页级缓存冲突色类数（模拟大容量 LLC/页着色的索引集合数）。
	ColorSets uint64 = 2048

	// BucketCount 是分布验收使用的粗桶数（1200 样本 → 每桶期望 37.5）。
	BucketCount int = 32
)

// RegionKind 标识内存区域类型。
type RegionKind string

const (
	RegionText   RegionKind = "text"   // 代码段（启动取指热路径）
	RegionRodata RegionKind = "rodata" // 只读数据
	RegionData   RegionKind = "data"   // 已初始化可写数据
	RegionBSS    RegionKind = "bss"    // 零初始化数据
	RegionHeap   RegionKind = "heap"   // brk/堆
	RegionStack  RegionKind = "stack"  // 主线程栈（虚拟预留）
	RegionMmap   RegionKind = "mmap"   // 匿名映射
	RegionGuard  RegionKind = "guard"  // 保护页
)

// RegionSpec 是区域的静态规格（大小/对齐），与种子无关。
type RegionSpec struct {
	Name  string     `json:"name"`
	Kind  RegionKind `json:"kind"`
	Size  uint64     `json:"size"`
	Align uint64     `json:"align"`
	Hot   bool       `json:"hot,omitempty"` // 启动热路径区域（分布/冲突指标取它）
}

// Region 是一次布局中某个区域的实际落点。
type Region struct {
	Name      string     `json:"name"`
	Kind      RegionKind `json:"kind"`
	Size      uint64     `json:"size"`
	Align     uint64     `json:"align"`
	Base      uint64     `json:"base"`        // 随机化后的页对齐基址
	Slot      int        `json:"slot"`        // 所属不相交槽位序号
	SlidePage uint64     `json:"slide_page"`  // 全局滑动页数
	JitterPag uint64     `json:"jitter_page"` // 槽内抖动页数
	Color     uint64     `json:"color"`       // Base/PageSize mod ColorSets 缓存色
	Hot       bool       `json:"hot,omitempty"`
}

// Layout 是一次进程重启观测到的完整内存布局计划。
type Layout struct {
	Version     int      `json:"version"`
	Seed        uint64   `json:"seed"`
	Mode        string   `json:"mode"` // random | fixed
	PageSize    uint64   `json:"page_size"`
	WindowBase  uint64   `json:"window_base"`
	WindowBytes uint64   `json:"window_bytes"`
	ColorSets   uint64   `json:"color_sets"`
	BucketCount int      `json:"bucket_count"`
	Bucket      int      `json:"bucket"` // 热区域在 [0,BucketCount) 的分布桶
	HotName     string   `json:"hot_name"`
	Regions     []Region `json:"regions"`
	Fingerprint string   `json:"fingerprint"` // 规范化内容的 SHA-256 hex
}

// Options 控制布局生成；零值不可用，请用 DefaultOptions。
type Options struct {
	PageSize    uint64
	WindowBase  uint64
	WindowBytes uint64
	SlotBytes   uint64
	SlidePages  uint64
	JitterPages uint64
	ColorSets   uint64
	Buckets     int
	Regions     []RegionSpec
}

// DefaultRegions 返回与小型安全骨架进程相称的默认区域表。
// Size 为虚拟预留字节数（栈等大块只预留、不全部驻留）。
func DefaultRegions() []RegionSpec {
	return []RegionSpec{
		{Name: "text", Kind: RegionText, Size: 1_800_000, Align: PageSize, Hot: true},
		{Name: "rodata", Kind: RegionRodata, Size: 320_000, Align: PageSize},
		{Name: "data", Kind: RegionData, Size: 128_000, Align: PageSize},
		{Name: "bss", Kind: RegionBSS, Size: 96_000, Align: PageSize},
		{Name: "heap", Kind: RegionHeap, Size: 512_000, Align: PageSize},
		{Name: "stack", Kind: RegionStack, Size: 8 << 20, Align: PageSize},
		{Name: "mmap", Kind: RegionMmap, Size: 2 << 20, Align: PageSize},
		{Name: "guard", Kind: RegionGuard, Size: PageSize, Align: PageSize},
	}
}

// DefaultOptions 返回验收使用的标准选项。
func DefaultOptions() Options {
	return Options{
		PageSize:    PageSize,
		WindowBase:  WindowBase,
		WindowBytes: WindowBytes,
		SlotBytes:   SlotBytes,
		SlidePages:  SlidePages,
		JitterPages: JitterPages,
		ColorSets:   ColorSets,
		Buckets:     BucketCount,
		Regions:     DefaultRegions(),
	}
}

// Validate 检查选项是否自洽（页对齐、槽位容得下区域与抖动、窗口容得下全部槽位+滑动）。
func (o Options) Validate() error {
	if o.PageSize == 0 || o.PageSize&(o.PageSize-1) != 0 {
		return fmt.Errorf("aslr: page size 必须是 2 的幂: %d", o.PageSize)
	}
	if o.WindowBase%o.PageSize != 0 || o.WindowBytes%o.PageSize != 0 {
		return errors.New("aslr: 窗口基址/大小必须页对齐")
	}
	if o.SlotBytes%o.PageSize != 0 || o.SlotBytes < o.PageSize*2 {
		return fmt.Errorf("aslr: 槽位大小非法: %d", o.SlotBytes)
	}
	if o.SlidePages == 0 || o.JitterPages == 0 || o.ColorSets == 0 || o.Buckets <= 0 {
		return errors.New("aslr: 滑动/抖动/色类/桶数必须为正")
	}
	if len(o.Regions) == 0 {
		return errors.New("aslr: 区域表为空")
	}
	slotPages := o.SlotBytes / o.PageSize
	for i, r := range o.Regions {
		if r.Size == 0 || r.Align == 0 || r.Align&(r.Align-1) != 0 {
			return fmt.Errorf("aslr: 区域 %d(%s) 大小/对齐非法", i, r.Name)
		}
		if r.Align < o.PageSize {
			return fmt.Errorf("aslr: 区域 %s 对齐 %d 小于页大小", r.Name, r.Align)
		}
		jitterBytes := o.JitterPages * o.PageSize
		if r.Size+r.Align+jitterBytes > o.SlotBytes {
			return fmt.Errorf("aslr: 区域 %s 大小+对齐+抖动(%d) 超出槽位 %d", r.Name, r.Size+r.Align+jitterBytes, o.SlotBytes)
		}
		_ = slotPages
	}
	need := uint64(len(o.Regions))*o.SlotBytes + o.SlidePages*o.PageSize + o.JitterPages*o.PageSize + o.SlotBytes
	if need > o.WindowBytes {
		return fmt.Errorf("aslr: 窗口 %d 容不下 %d 个槽位+滑动+抖动（需要 %d）", o.WindowBytes, len(o.Regions), need)
	}
	if o.Buckets > int(o.ColorSets) {
		return fmt.Errorf("aslr: 桶数 %d 不应超过色类数 %d", o.Buckets, o.ColorSets)
	}
	return nil
}

// splitMix64 是确定性、零分配、位混合良好的 64 位 PRNG。
// 固定种子 → 固定序列；不同种子经雪崩后输出统计独立。
type splitMix64 struct{ state uint64 }

func newSplitMix64(seed uint64) *splitMix64 { return &splitMix64{state: seed} }

func (r *splitMix64) uint64() uint64 {
	r.state += 0x9E3779B97F4A7C15
	z := r.state
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
	z = (z ^ (z >> 27)) * 0x94D049BB133111EB
	return z ^ (z >> 31)
}

// modPow2OrExactMod 返回 [0,n) 均匀随机数；调用方保证 n 整除 2^64 或接受取模偏置。
func (r *splitMix64) bounded(n uint64) uint64 { return r.uint64() % n }

// Generate 用给定种子生成布局。mode 仅用于报告（SeedFixed/SeedRandom 对应的字符串由调用方传入）。
func Generate(seed uint64, mode string, opts Options) (*Layout, error) {
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	rng := newSplitMix64(seed ^ 0x243F6A8885A308D3) // 常数扰动，避免种子 0 退化
	slidePage := rng.bounded(opts.SlidePages)

	l := &Layout{
		Version:     SchemaVersion,
		Seed:        seed,
		Mode:        mode,
		PageSize:    opts.PageSize,
		WindowBase:  opts.WindowBase,
		WindowBytes: opts.WindowBytes,
		ColorSets:   opts.ColorSets,
		BucketCount: opts.Buckets,
		Regions:     make([]Region, 0, len(opts.Regions)),
	}
	hotName := ""
	for i, spec := range opts.Regions {
		jitterPage := rng.bounded(opts.JitterPages)
		base := opts.WindowBase + uint64(i)*opts.SlotBytes +
			slidePage*opts.PageSize + jitterPage*opts.PageSize
		base = alignUp(base, spec.Align)
		color := (base / opts.PageSize) % opts.ColorSets
		reg := Region{
			Name:      spec.Name,
			Kind:      spec.Kind,
			Size:      spec.Size,
			Align:     spec.Align,
			Base:      base,
			Slot:      i,
			SlidePage: slidePage,
			JitterPag: jitterPage,
			Color:     color,
			Hot:       spec.Hot,
		}
		l.Regions = append(l.Regions, reg)
		if spec.Hot {
			hotName = spec.Name
			l.Bucket = int(color % uint64(opts.Buckets))
		}
	}
	if hotName == "" {
		// 没有显式热区域时退化为第一个区域，保证分布指标总有定义。
		hotName = opts.Regions[0].Name
		l.Bucket = int(l.Regions[0].Color % uint64(opts.Buckets))
	}
	l.HotName = hotName
	l.Fingerprint = FingerprintOf(l)
	return l, nil
}

// GenerateRandom 用 CSPRNG 种子生成一次随机重启布局。
func GenerateRandom(opts Options) (*Layout, error) {
	seed, err := RandomSeed()
	if err != nil {
		return nil, err
	}
	return Generate(seed, "random", opts)
}

// GenerateFixed 用固定种子生成确定性布局（边界入口）。
func GenerateFixed(seed uint64, opts Options) (*Layout, error) {
	return Generate(seed, "fixed", opts)
}

func alignUp(v, a uint64) uint64 { return (v + a - 1) &^ (a - 1) }

// HotRegion 返回标记为 hot 的区域（不存在则返回第一个）。
func (l *Layout) HotRegion() Region {
	for _, r := range l.Regions {
		if r.Hot {
			return r
		}
	}
	if len(l.Regions) > 0 {
		return l.Regions[0]
	}
	return Region{}
}

// CanonicalString 生成参与指纹的规范化内容：字段顺序固定，不含 Fingerprint 自身。
func (l *Layout) CanonicalString() string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("v%d|seed=%d|mode=%s|page=%d|wb=%#x|wbbytes=%d|colors=%d|buckets=%d|hot=%s\n",
		l.Version, l.Seed, l.Mode, l.PageSize, l.WindowBase, l.WindowBytes, l.ColorSets, l.BucketCount, l.HotName))
	for _, r := range l.Regions {
		b.WriteString(fmt.Sprintf("%s|%s|size=%d|align=%d|base=%#x|slot=%d|slide=%d|jitter=%d|color=%d|hot=%t\n",
			r.Name, r.Kind, r.Size, r.Align, r.Base, r.Slot, r.SlidePage, r.JitterPag, r.Color, r.Hot))
	}
	return b.String()
}

// FingerprintOf 计算布局规范化内容的 SHA-256 hex 指纹。
func FingerprintOf(l *Layout) string {
	sum := sha256.Sum256([]byte(l.CanonicalString()))
	return hex.EncodeToString(sum[:])
}

// PlanCanonicalString 只描述几何落点（区域名→基址），不含种子/模式等元数据。
// 它回答的是“两次重启的内存布局本身是否不同”，避免指纹因包含 seed 而
// 天然唯一、掩盖几何碰撞。
func (l *Layout) PlanCanonicalString() string {
	var b strings.Builder
	for _, r := range l.Regions {
		b.WriteString(fmt.Sprintf("%s=%#x;", r.Name, r.Base))
	}
	return b.String()
}

// PlanKey 是纯几何布局键的 SHA-256 hex。
func (l *Layout) PlanKey() string {
	sum := sha256.Sum256([]byte(l.PlanCanonicalString()))
	return hex.EncodeToString(sum[:])
}

// VerifyFingerprint 重算并比对指纹，检测观测记录被篡改/序列化不一致。
func (l *Layout) VerifyFingerprint() bool {
	return l.Fingerprint == FingerprintOf(l)
}

// EqualBasePlan 比较两个布局的区域基址计划（忽略指纹/模式等元数据）。
func (l *Layout) EqualBasePlan(o *Layout) bool {
	if l == nil || o == nil || len(l.Regions) != len(o.Regions) {
		return false
	}
	for i := range l.Regions {
		if l.Regions[i].Name != o.Regions[i].Name || l.Regions[i].Base != o.Regions[i].Base {
			return false
		}
	}
	return true
}

// Clone 深拷贝布局（含 Regions 切片），用于不可变快照发布。
func (l *Layout) Clone() *Layout {
	if l == nil {
		return nil
	}
	cp := *l
	cp.Regions = append([]Region(nil), l.Regions...)
	return &cp
}

// DisjointAndInWindow 是布局合法性校验：所有区域对齐、落在窗口内、槽位互不重叠。
func (l *Layout) DisjointAndInWindow() bool {
	if l == nil || len(l.Regions) == 0 {
		return false
	}
	type span struct{ lo, hi uint64 }
	spans := make([]span, 0, len(l.Regions))
	for _, r := range l.Regions {
		if r.Base%r.Align != 0 {
			return false
		}
		if r.Base < l.WindowBase || r.Base+r.Size > l.WindowBase+l.WindowBytes {
			return false
		}
		spans = append(spans, span{r.Base, r.Base + r.Size})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].lo < spans[j].lo })
	for i := 1; i < len(spans); i++ {
		if spans[i].lo < spans[i-1].hi {
			return false // 重叠
		}
	}
	return true
}
