package cipher

import (
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"math/bits"
	"strings"
)

// 可协商的参数空间由三根轴组成：
//
//	密钥交换 5 种 × AEAD 2 种 × KDF 哈希 4 种 = 40 种组合。
//
// 旧实现按客户端给出的顺序逐组试握手，两端都支持全部组合时要试满 40 组，
// 单次握手从 5ms 涨到 120ms。这里把每端的参数集合压成 40 位的位图，
// 协商退化为一次与运算加一次 bit 扫描：结果与组合数量无关，且不分配内存。
const (
	// MaxSuites 是参数组合的总数。
	MaxSuites = 40
)

// SuiteID 是参数组合在规范优先级表中的下标，0 优先级最高。
type SuiteID uint8

// Suite 是一组具体参数：密钥交换 + 对称加密 + KDF 哈希。
type Suite struct {
	ID    SuiteID // 规范优先级，数值越小越优先
	Name  string  // 形如 x25519-aes-256-gcm-sha256
	Group string  // 密钥交换组
	AEAD  string  // 对称加密算法
	Hash  string  // HKDF 使用的哈希

	group int // groups 下标
	aead  int // aeads 下标
	hash  int // hashes 下标
}

// kexGroup 是一个密钥交换组；两条曲线表示混合密钥交换。
type kexGroup struct {
	name   string
	curves []ecdh.Curve
}

// 组的顺序即规范优先级：优先 X25519，其次是抗量子迁移常用的混合组。
var groups = []kexGroup{
	{name: "x25519", curves: []ecdh.Curve{ecdh.X25519()}},
	{name: "x25519+p256", curves: []ecdh.Curve{ecdh.X25519(), ecdh.P256()}},
	{name: "p256", curves: []ecdh.Curve{ecdh.P256()}},
	{name: "p384", curves: []ecdh.Curve{ecdh.P384()}},
	{name: "p521", curves: []ecdh.Curve{ecdh.P521()}},
}

// hashSpec 是 KDF 哈希算法。
type hashSpec struct {
	name string
	new  func() hash.Hash
}

// 哈希顺序即规范优先级；全部来自标准库，不引入第三方依赖。
var hashes = []hashSpec{
	{name: "sha256", new: sha256.New},
	{name: "sha384", new: sha512.New384},
	{name: "sha512/256", new: sha512.New512_256},
	{name: "sha512", new: sha512.New},
}

// aeadSpec 是对称加密算法。
type aeadSpec struct {
	name   string
	keyLen int
}

var aeads = []aeadSpec{
	{name: "aes-256-gcm", keyLen: 32},
	{name: "aes-128-gcm", keyLen: 16},
}

// suiteList 按规范优先级排列全部 40 种组合，Offer 的第 i 位对应 suiteList[i]。
var suiteList = buildSuites()

var suiteByName = func() map[string]Suite {
	m := make(map[string]Suite, len(suiteList))
	for _, s := range suiteList {
		m[s.Name] = s
	}
	return m
}()

func buildSuites() []Suite {
	out := make([]Suite, 0, MaxSuites)
	id := SuiteID(0)
	for gi, g := range groups {
		for ai, a := range aeads {
			for hi, h := range hashes {
				out = append(out, Suite{
					ID:    id,
					Name:  g.name + "-" + a.name + "-" + h.name,
					Group: g.name,
					AEAD:  a.name,
					Hash:  h.name,
					group: gi,
					aead:  ai,
					hash:  hi,
				})
				id++
			}
		}
	}
	return out
}

// Suites 返回全部组合的副本，按规范优先级排列。
func Suites() []Suite {
	out := make([]Suite, len(suiteList))
	copy(out, suiteList)
	return out
}

// LookupSuite 按名字查找组合。
func LookupSuite(name string) (Suite, bool) {
	s, ok := suiteByName[name]
	return s, ok
}

// Offer 是一端支持的组合集合，位 i 置位表示支持 suiteList[i]。
//
// 只用了 40 位，其余位必须保持为 0；Negotiate 会自动忽略越界位。
type Offer uint64

// AllSuites 返回支持全部 40 种组合的集合。
func AllSuites() Offer {
	return Offer(uint64(1)<<len(suiteList) - 1)
}

// OfferOf 构造支持给定 ID 的集合；越界 ID 被忽略。
func OfferOf(ids ...SuiteID) Offer {
	var o Offer
	for _, id := range ids {
		if int(id) < len(suiteList) {
			o |= 1 << id
		}
	}
	return o
}

// hasGroup 判断集合中是否有任何组合使用该组。
func (o Offer) hasGroup(gi int) bool {
	for _, s := range suiteList {
		if s.group == gi && o.Has(s.ID) {
			return true
		}
	}
	return false
}

// OfferFromNames 按组合名构造集合，未知名字返回 ErrUnknownSuite。
func OfferFromNames(names ...string) (Offer, error) {
	var o Offer
	for _, n := range names {
		s, ok := LookupSuite(n)
		if !ok {
			return 0, fmt.Errorf("%w: %q", ErrUnknownSuite, n)
		}
		o |= 1 << s.ID
	}
	return o, nil
}

// Has 判断是否支持某组合。
func (o Offer) Has(id SuiteID) bool {
	return int(id) < len(suiteList) && o&(1<<id) != 0
}

// Count 返回支持的组合数。
func (o Offer) Count() int { return bits.OnesCount64(uint64(o)) }

// IDs 返回支持的组合 ID，按优先级升序。
func (o Offer) IDs() []SuiteID {
	out := make([]SuiteID, 0, o.Count())
	for rest := uint64(o); rest != 0; rest &= rest - 1 {
		out = append(out, SuiteID(bits.TrailingZeros64(rest)))
	}
	return out
}

// String 返回可读的组合名列表。
func (o Offer) String() string {
	ids := o.IDs()
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = suiteList[id].Name
	}
	return strings.Join(names, ",")
}

// ErrUnknownSuite 表示引用了未注册的组合名。
var ErrUnknownSuite = errors.New("cipher: 未知参数组合")

// Negotiate 返回双方共同支持且规范优先级最高的组合。
//
// 复杂度为 O(1)：一次与运算找到交集，TrailingZeros 取最高优先级。
// 协商结果只由两个集合决定（与调用方向无关），且不分配内存。
// 当双方集合完全相同、或交集只剩一种组合时，走的是同一条常数路径。
func Negotiate(local, peer Offer) (Suite, bool) {
	common := uint64(local&peer) & uint64(AllSuites())
	if common == 0 {
		return Suite{}, false
	}
	return suiteList[bits.TrailingZeros64(common)], true
}

// MustNegotiate 同 Negotiate，但无共同组合时 panic，供启动期配置自检使用。
func MustNegotiate(local, peer Offer) Suite {
	s, ok := Negotiate(local, peer)
	if !ok {
		panic(ErrNoCommonSuite)
	}
	return s
}
