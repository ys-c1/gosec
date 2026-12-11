package ptrace

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"sync/atomic"
)

// KeySize 是持钥进程中密钥的字节长度（256 位）。
const KeySize = 32

// DeriveKey 用确定性种子派生一把 32 字节密钥，
// 让验收回放可重复、报告中的指纹稳定。
func DeriveKey(seed string) []byte {
	sum := sha256.Sum256([]byte(seed))
	return sum[:]
}

// KeyHolder 模拟“持有密钥的目标进程”。
//
// 密钥在构造时复制进结构体，之后不可变；任何 ReadKey 都返回独立副本，
// 调用方篡改读到的副本不会影响持钥进程中的权威密钥，
// 因此 300 次读出的内容可以、也必须与权威密钥逐字节一致。
type KeyHolder struct {
	creds Creds
	key   []byte
	reads atomic.Uint64
}

// NewKeyHolder 创建一个以 uid/pid 为进程凭据、持有 key 的目标进程。
// 传入的 key 会被复制，调用方之后修改原切片不影响持有者。
func NewKeyHolder(uid, pid int, key []byte) *KeyHolder {
	k := make([]byte, len(key))
	copy(k, key)
	return &KeyHolder{creds: Creds{UID: uid, PID: pid}, key: k}
}

// Creds 返回持钥进程的凭据（不含能力位；密钥进程本身不需要 CAP_SYS_PTRACE）。
func (h *KeyHolder) Creds() Creds { return h.creds }

// keyCopy 返回权威密钥的独立副本。
func (h *KeyHolder) keyCopy() []byte {
	out := make([]byte, len(h.key))
	copy(out, h.key)
	return out
}

// Key 返回权威密钥的副本（模拟附加成功后从目标内存读出的字节）。
func (h *KeyHolder) Key() []byte { return h.keyCopy() }

// Fingerprint 返回权威密钥的 SHA-256 十六进制指纹，用于一致性核对。
func (h *KeyHolder) Fingerprint() string { return FingerprintBytes(h.key) }

// FingerprintBytes 返回任意字节的 SHA-256 十六进制指纹。
func FingerprintBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ReadCount 返回累计读出密钥的次数。
func (h *KeyHolder) ReadCount() uint64 { return h.reads.Load() }

// ReadKey 模拟一次成功附加后的内存读取：返回密钥副本并计数。
func (h *KeyHolder) ReadKey() []byte {
	h.reads.Add(1)
	return h.keyCopy()
}

// EqualKey 报告给定字节是否与权威密钥逐字节相等。
func (h *KeyHolder) EqualKey(b []byte) bool { return bytes.Equal(b, h.key) }

// Session 表示一次已获授权的附加会话。
// 只有 Gate 判定 Allow 时才会构造 Session；未授权调用方拿不到
// Session，也就无法走到 ReadKey 读出密钥。
type Session struct {
	holder *KeyHolder
	caller Creds
}

// Caller 返回该附加会话的调用方凭据。
func (s *Session) Caller() Creds { return s.caller }

// Target 返回被附加的持钥进程凭据。
func (s *Session) Target() Creds { return s.holder.Creds() }

// ReadKey 在已建立的附加会话上读取密钥副本。
func (s *Session) ReadKey() []byte { return s.holder.ReadKey() }

// Attach 在 Gate 上完成一次“附加 + 授权”：
// 判定通过返回非空 Session；判定拒绝时 Session 为 nil，
// 调用方必须检查 Decision.Allow，不得继续读取。
func (g *Gate) Attach(h *KeyHolder, caller Creds, ancestor bool) (*Session, Decision) {
	req := AttachRequest{Caller: caller, Target: h.Creds(), Ancestor: ancestor}
	d := g.Authorize(req)
	if !d.Allow {
		return nil, d
	}
	return &Session{holder: h, caller: caller}, d
}
