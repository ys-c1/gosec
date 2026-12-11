package entropy

import (
	"context"
	"crypto/rand"
	"io"
	"time"
)

// DefaultKeyBytes 是会话密钥长度：32 字节 = 256 位，
// 与 AES-256 / 现代 TLS 握手的密钥口径一致。
const DefaultKeyBytes = 32

// KeyGenerator 在熵池水位达标之后才产出密钥材料。
//
// 水位不足时 Generate 阻塞在 Pool.Wait 上：调用方既拿不到
// 低熵密钥（杜绝“32 位就判充足”），也不会收到一次失败；
// 水位越线的瞬间，所有并发的 Generate 同时恢复。
type KeyGenerator struct {
	pool     *Pool
	keyBytes int
	rand     io.Reader
	now      func() time.Time
}

// NewKeyGenerator 使用默认 256 位密钥长度与 crypto/rand 构造生成器。
func NewKeyGenerator(pool *Pool) *KeyGenerator {
	return NewKeyGeneratorWithOptions(pool, DefaultKeyBytes, rand.Reader)
}

// NewKeyGeneratorWithOptions 允许注入密钥长度与随机源（测试可注入
// 确定性 reader）；r 为 nil 时回退到 crypto/rand。
func NewKeyGeneratorWithOptions(pool *Pool, keyBytes int, r io.Reader) *KeyGenerator {
	if keyBytes <= 0 {
		keyBytes = DefaultKeyBytes
	}
	if r == nil {
		r = rand.Reader
	}
	return &KeyGenerator{
		pool:     pool,
		keyBytes: keyBytes,
		rand:     r,
		now:      time.Now,
	}
}

// GeneratedKey 是一次密钥生成的结果与可核验证据。
type GeneratedKey struct {
	// Key 为密钥材料，长度恒为 KeyBits/8。
	Key []byte
	// KeyBits 为密钥位长。
	KeyBits int
	// Waited 是在熵水位闸门上实际阻塞的时长。
	Waited time.Duration
	// GeneratedAt 是通过闸门、取到密钥后的单调时钟时刻。
	GeneratedAt time.Time
	// Watermark 是生成完成时观测到的池水位。
	Watermark int
}

// Generate 先等待熵池充足，再从密码学随机源取密钥。
// 闸门等待期间 ctx 取消会原样返回错误；随机源读取失败也会返回错误，
// 调用方据此计入失败而不是静默使用空密钥。
func (g *KeyGenerator) Generate(ctx context.Context) (*GeneratedKey, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	waitStart := g.now()
	if err := g.pool.Wait(ctx); err != nil {
		return nil, err
	}
	waited := g.now().Sub(waitStart)

	key := make([]byte, g.keyBytes)
	if _, err := io.ReadFull(g.rand, key); err != nil {
		return nil, err
	}
	return &GeneratedKey{
		Key:         key,
		KeyBits:     g.keyBytes * 8,
		Waited:      waited,
		GeneratedAt: g.now(),
		Watermark:   g.pool.Bits(),
	}, nil
}
