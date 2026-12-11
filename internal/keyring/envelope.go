package keyring

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// 信封二进制布局（大端），版本号写在信封头部并作为 GCM 附加认证数据：
//
//	偏移  长度  字段
//	0     4    魔数 "GKR1"
//	4     4    密钥版本 version（uint32）
//	8     1    密钥 ID 长度 n（0..255）
//	9     n    密钥 ID（UTF-8）
//	9+n   12   AES-GCM nonce
//	9+n+12 ..  密文 + 16 字节 GCM 认证标签
//
// 解密时只按头部版本取钥：历史密文由哪个版本封存，就必须用哪个版本解开，
// 与“当前正在使用哪个版本”无关。头部整体作为 AAD，版本或 ID 被篡改会直接
// 认证失败，而不会被当成另一把密钥的密文处理。
const (
	envelopeMagic = "GKR1"
	magicLen      = 4
	versionLen    = 4
	idLenLen      = 1
	nonceSize     = 12 // AES-GCM 标准 nonce 长度
	tagSize       = 16 // GCM 认证标签长度
	maxIDLen      = 255
)

var (
	// ErrBadEnvelope 信封过短、魔数不符或头部越界。
	ErrBadEnvelope = errors.New("keyring: 非法密钥信封")
	// ErrUnknownVersion 信封指向的版本不在密钥环中——旧密钥被删除时，
	// 历史数据就会落到这个错误，正是题面 300 份档案无法解开的根因。
	ErrUnknownVersion = errors.New("keyring: 信封对应的密钥版本不存在")
	// ErrDecrypt 认证失败：密钥不匹配或密文/头部被篡改。
	ErrDecrypt = errors.New("keyring: 解密失败")
)

// sealEnvelope 用指定版本密钥密封明文，返回完整信封。
// k 的 AEAD 在创建版本时一次性构造，可并发调用 Seal。
func sealEnvelope(k *VersionedKey, plaintext []byte) ([]byte, error) {
	if k == nil || k.aead == nil {
		return nil, fmt.Errorf("%w: 密钥版本未初始化", ErrBadEnvelope)
	}
	id := []byte(k.ID)
	if len(id) > maxIDLen {
		return nil, fmt.Errorf("%w: key id 长度 %d 超过 %d", ErrBadEnvelope, len(id), maxIDLen)
	}
	if k.Version < 0 || uint64(k.Version) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("%w: 版本号 %d 超出 uint32", ErrBadEnvelope, k.Version)
	}

	headerLen := magicLen + versionLen + idLenLen + len(id) + nonceSize
	header := make([]byte, 0, headerLen)
	header = append(header, envelopeMagic...)
	var vb [versionLen]byte
	binary.BigEndian.PutUint32(vb[:], uint32(k.Version))
	header = append(header, vb[:]...)
	header = append(header, byte(len(id)))
	header = append(header, id...)

	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("keyring: 生成 nonce 失败: %w", err)
	}
	header = append(header, nonce...)

	out := make([]byte, 0, headerLen+len(plaintext)+tagSize)
	out = append(out, header...)
	// AAD 为完整头部（含版本、ID、nonce），把版本钉死在密文上。
	sealed := k.aead.Seal(nil, nonce, plaintext, header)
	out = append(out, sealed...)
	return out, nil
}

// openEnvelope 解析信封并通过 resolve 按版本取出密钥后解密。
// resolve 由 Manager 提供（加读锁查版本表）；查不到版本返回 nil。
func openEnvelope(env []byte, resolve func(version int) *VersionedKey) (plaintext []byte, version int, keyID string, err error) {
	minLen := magicLen + versionLen + idLenLen + nonceSize + tagSize
	if len(env) < minLen {
		return nil, 0, "", fmt.Errorf("%w: 长度 %d 小于最小长度 %d", ErrBadEnvelope, len(env), minLen)
	}
	if string(env[:magicLen]) != envelopeMagic {
		return nil, 0, "", fmt.Errorf("%w: 魔数不匹配", ErrBadEnvelope)
	}

	pos := magicLen
	version = int(binary.BigEndian.Uint32(env[pos : pos+versionLen]))
	pos += versionLen
	idLen := int(env[pos])
	pos += idLenLen
	if idLen > maxIDLen || pos+idLen+nonceSize+tagSize > len(env) {
		return nil, version, "", fmt.Errorf("%w: 密钥 ID 或 nonce 头部越界", ErrBadEnvelope)
	}
	keyID = string(env[pos : pos+idLen])
	pos += idLen
	nonce := env[pos : pos+nonceSize]
	pos += nonceSize
	headerEnd := pos // 头部即 env[:headerEnd]

	k := resolve(version)
	if k == nil {
		return nil, version, keyID, fmt.Errorf("%w: version=%d id=%q（旧版本未保留）", ErrUnknownVersion, version, keyID)
	}
	ciphertext := env[headerEnd:]
	pt, err := k.aead.Open(nil, nonce, ciphertext, env[:headerEnd])
	if err != nil {
		return nil, version, keyID, fmt.Errorf("%w: version=%d id=%q: %v", ErrDecrypt, version, keyID, err)
	}
	return pt, version, keyID, nil
}
