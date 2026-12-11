package entropy

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"
)

// Handshake 是一次握手成功后留下的可核验记录。
type Handshake struct {
	// ConnID 是连接序号（0..Connections-1）。
	ConnID int
	// KeyFingerprint 是会话密钥的 SHA-256 指纹（hex），用于唯一性核对。
	KeyFingerprint string
	// Transcript 是把协议标签、连接号与会话密钥混入的握手转录摘要。
	Transcript [sha256.Size]byte
	// KeyBits 是本次握手使用的密钥位长。
	KeyBits int
	// Waited 是该连接在熵闸门上等待的时长。
	Waited time.Duration
	// GeneratedAt 是密钥生成完成的单调时钟时刻。
	GeneratedAt time.Time
	// Watermark 是密钥生成时观测到的熵池水位。
	Watermark int
}

// HandshakeServer 模拟 TLS 风格的握手端点：每个连接先经过熵水位闸门
// 生成会话密钥，再完成握手转录。低水位时 Handle 阻塞等待，而不是
// 超时失败或降级使用弱密钥。
type HandshakeServer struct {
	gen *KeyGenerator
}

// NewHandshakeServer 在给定熵池上构造握手端点。
func NewHandshakeServer(pool *Pool) *HandshakeServer {
	return &HandshakeServer{gen: NewKeyGenerator(pool)}
}

// Handle 处理一条连接的完整握手：闸门取密钥 → 计算密钥指纹与转录。
// 任一步失败都返回错误，由场景统计为握手失败。
func (s *HandshakeServer) Handle(ctx context.Context, connID int) (*Handshake, error) {
	gk, err := s.gen.Generate(ctx)
	if err != nil {
		return nil, fmt.Errorf("entropy gate for connection %d: %w", connID, err)
	}

	h := sha256.New()
	_, _ = h.Write([]byte("gosec-entropy-handshake/v1"))
	var idBuf [8]byte
	binary.BigEndian.PutUint64(idBuf[:], uint64(connID))
	_, _ = h.Write(idBuf[:])
	_, _ = h.Write(gk.Key)

	var transcript [sha256.Size]byte
	copy(transcript[:], h.Sum(nil))

	keySum := sha256.Sum256(gk.Key)
	return &Handshake{
		ConnID:         connID,
		KeyFingerprint: hex.EncodeToString(keySum[:]),
		Transcript:     transcript,
		KeyBits:        gk.KeyBits,
		Waited:         gk.Waited,
		GeneratedAt:    gk.GeneratedAt,
		Watermark:      gk.Watermark,
	}, nil
}
