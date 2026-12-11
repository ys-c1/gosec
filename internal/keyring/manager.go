package keyring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// 密钥环层面的错误。用 errors.Is 可判定具体拒因。
var (
	// ErrEmptyRing 环里没有任何密钥（未初始化或被清空）。
	ErrEmptyRing = errors.New("keyring: 密钥环中没有可用密钥")
	// ErrKeyExpired 当前密钥已到寿命终点，加密被失败关闭拒绝。
	ErrKeyExpired = errors.New("keyring: 密钥已到期，禁止用于新的加密")
)

// 审计事件类型。
const (
	EventEncrypt = "encrypt"
	EventDecrypt = "decrypt"
	EventRotate  = "rotate"
	EventReject  = "reject"
)

// KeySource 生成新版本的密钥材料，约定返回 32 字节（AES-256）。
// 生产用随机源；测试与验收回放可注入确定性派生源。
type KeySource func(version int) ([]byte, error)

// AuditEvent 是一次密钥环操作的观测记录，供审计钩子与验收计数使用。
type AuditEvent struct {
	Type       string
	Version    int // 本次操作涉及的版本（加密/解密/被拒密钥）
	NewVersion int // 轮换后新版本
	OK         bool
	Err        error
	At         time.Time
}

// AuditHook 接收审计事件。实现必须尽快返回，且不得在回调里回调 Manager
// （Manager 在解锁后才触发钩子，但回调自身的重入语义由实现方保证）。
type AuditHook func(AuditEvent)

// Option 配置 Manager。
type Option func(*Manager)

// WithClock 注入时间来源。
func WithClock(c Clock) Option {
	return func(m *Manager) {
		if c != nil {
			m.clock = c
		}
	}
}

// WithKeySource 注入密钥材料生成器。
func WithKeySource(src KeySource) Option {
	return func(m *Manager) {
		if src != nil {
			m.source = src
		}
	}
}

// WithAuditHook 注册审计回调。
func WithAuditHook(h AuditHook) Option {
	return func(m *Manager) { m.hook = h }
}

// VersionedKey 是一个不可变的密钥版本。材料与 AEAD 在创建后不再变化，
// 可被多个 goroutine 并发使用；轮换后它仍留在环中，专门用于解开历史密文。
type VersionedKey struct {
	ID        string
	Version   int
	CreatedAt time.Time
	ExpiresAt time.Time // CreatedAt + Policy.Lifetime
	RotateAt  time.Time // CreatedAt + Policy.RotateAge

	secret [32]byte
	aead   cipher.AEAD
}

// Expired 报告 now 时刻是否已到寿命终点。口径为 now >= ExpiresAt，
// 恰好在到期瞬间也判过期——到期即不可用于加密。
func (k *VersionedKey) Expired(now time.Time) bool {
	return !now.Before(k.ExpiresAt)
}

// RotationDue 报告 now 时刻是否到达轮换阈值。口径为 now >= RotateAt，
// 阈值边界等值即到龄。
func (k *VersionedKey) RotationDue(now time.Time) bool {
	return !now.Before(k.RotateAt)
}

// Fingerprint 返回密钥材料的 SHA-256 指纹前 16 个十六进制字符，
// 用于观测“不同版本材料确实不同”，不暴露密钥本身。
func (k *VersionedKey) Fingerprint() string {
	sum := sha256.Sum256(k.secret[:])
	return fmt.Sprintf("%x", sum[:8])
}

// Stats 是密钥环的线程安全计数快照。
type Stats struct {
	Encrypts         uint64 // 成功加密次数
	DecryptOK        uint64 // 成功解密次数
	DecryptFailed    uint64 // 解密失败次数（含未知版本/认证失败）
	ExpiredRejects   uint64 // 因密钥到期被拒绝的加密次数
	Rotations        uint64 // 实际完成的轮换次数
	CurrentVersion   int    // 当前加密版本
	RetainedVersions int    // 环中保留的版本总数（含已过期/已退役）
}

// Manager 是版本化密钥环，三条不变量由它保证：
//
//  1. 加密只选当前版本；当前版本到期则失败关闭返回 ErrKeyExpired，
//     绝不会静默改用过期密钥；
//  2. 轮换在互斥锁内原子完成“生成新版本 + 切换 current”，版本号单调不重复；
//  3. 解密只按信封头部版本查对应密钥，过期与退役版本一律保留可用，
//     因而轮换、到期都不会让历史数据失去解密能力。
type Manager struct {
	policy Policy
	clock  Clock
	source KeySource
	hook   AuditHook

	mu       sync.RWMutex
	versions map[int]*VersionedKey
	current  int
	nextVer  int

	encrypts      atomic.Uint64
	decryptOK     atomic.Uint64
	decryptFailed atomic.Uint64
	expiredRej    atomic.Uint64
	rotations     atomic.Uint64

	encVer map[int]*atomic.Uint64
	decVer map[int]*atomic.Uint64
	cntMu  sync.Mutex
}

// NewManager 按策略创建密钥环并生成版本 1 的当前密钥。
func NewManager(policy Policy, opts ...Option) (*Manager, error) {
	m := &Manager{
		policy:   policy.Normalize(),
		clock:    SystemClock{},
		source:   randomKeySource,
		versions: make(map[int]*VersionedKey),
		encVer:   make(map[int]*atomic.Uint64),
		decVer:   make(map[int]*atomic.Uint64),
	}
	for _, opt := range opts {
		opt(m)
	}
	if m.clock == nil {
		m.clock = SystemClock{}
	}
	if m.source == nil {
		m.source = randomKeySource
	}

	now := m.clock.Now()
	k, err := m.buildKey(1, "key-v1", now)
	if err != nil {
		return nil, err
	}
	m.versions[1] = k
	m.current = 1
	m.nextVer = 2
	return m, nil
}

// randomKeySource 用 crypto/rand 生成 32 字节 AES-256 密钥。
func randomKeySource(int) ([]byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("keyring: 随机密钥生成失败: %w", err)
	}
	return b, nil
}

// DeterministicKeySource 用 prefix 与版本号派生 32 字节密钥，
// 仅用于测试与确定性验收回放；生产环境应使用随机源。
func DeterministicKeySource(prefix string) KeySource {
	return func(version int) ([]byte, error) {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s#version=%d", prefix, version)))
		return sum[:], nil
	}
}

// buildKey 构造一个不可变版本密钥（含缓存的 GCM AEAD）。
// 不触碰版本表；版本号唯一性由调用方在写锁内保证。
func (m *Manager) buildKey(version int, id string, now time.Time) (*VersionedKey, error) {
	secret, err := m.source(version)
	if err != nil {
		return nil, fmt.Errorf("keyring: 生成版本 %d 密钥材料失败: %w", version, err)
	}
	if len(secret) != 32 {
		return nil, fmt.Errorf("keyring: 版本 %d 密钥长度必须为 32 字节(AES-256)，实际 %d", version, len(secret))
	}
	var material [32]byte
	copy(material[:], secret)

	block, err := aes.NewCipher(material[:])
	if err != nil {
		return nil, fmt.Errorf("keyring: 版本 %d 构造 AES cipher 失败: %w", version, err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("keyring: 版本 %d 构造 GCM 失败: %w", version, err)
	}
	return &VersionedKey{
		ID:        id,
		Version:   version,
		CreatedAt: now,
		ExpiresAt: now.Add(m.policy.Lifetime),
		RotateAt:  now.Add(m.policy.RotateAge),
		secret:    material,
		aead:      aead,
	}, nil
}

// Rotate 无条件生成下一版本并原子切换为当前加密密钥。
// 旧版本全部保留在环中，仍可解密历史信封。
func (m *Manager) Rotate() (*VersionedKey, error) {
	m.mu.Lock()
	version := m.nextVer
	now := m.clock.Now()
	k, err := m.buildKey(version, fmt.Sprintf("key-v%d", version), now)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	m.versions[version] = k
	m.nextVer++
	old := m.current
	m.current = version
	m.mu.Unlock()

	m.rotations.Add(1)
	m.emit(AuditEvent{Type: EventRotate, Version: old, NewVersion: version, OK: true, At: now})
	return k, nil
}

// RotateIfDue 按策略检查当前密钥是否到达寿命轮换边界，到达则轮换一次。
//
// 边界含等值：now 恰好等于当前密钥 RotateAt 时判定到龄。并发调用下，
// 轮换检查与版本切换在同一把写锁内串行完成，先到者切换版本，后到者
// 看到新当前版本（其 RotateAt 在未来），返回 didRotate=false，不会产生重复版本。
// 调度器应周期性调用本方法；若调度长期停摆导致当前密钥越过 ExpiresAt，
// 本方法仍会补建新版本，但在此之前 Encrypt 会按“到期即不可用”拒绝。
func (m *Manager) RotateIfDue() (k *VersionedKey, didRotate bool, err error) {
	now := m.clock.Now()

	m.mu.Lock()
	cur := m.versions[m.current]
	if cur == nil || !cur.RotationDue(now) {
		m.mu.Unlock()
		return nil, false, nil
	}
	version := m.nextVer
	nk, buildErr := m.buildKey(version, fmt.Sprintf("key-v%d", version), now)
	if buildErr != nil {
		m.mu.Unlock()
		return nil, false, buildErr
	}
	m.versions[version] = nk
	m.nextVer++
	old := m.current
	m.current = version
	m.mu.Unlock()

	m.rotations.Add(1)
	m.emit(AuditEvent{Type: EventRotate, Version: old, NewVersion: version, OK: true, At: now})
	return nk, true, nil
}

// Sealed 是一次加密的结果。Data 是可持久化的版本化信封，
// Version 与信封头部一致，是并发观测“加密用了哪个版本”的依据。
type Sealed struct {
	Version int
	KeyID   string
	Data    []byte
}

// Encrypt 用当前版本密钥加密明文。
//
// 取当前版本指针后立即释放读锁：VersionedKey 不可变，真正的 AEAD 密封
// 不需要持锁，因此轮换不会把一次加密劈成两个版本。当前密钥缺失或已到期时
// 返回包裹 ErrKeyExpired 的错误并累加 ExpiredRejects，失败关闭。
func (m *Manager) Encrypt(plaintext []byte) (*Sealed, error) {
	now := m.clock.Now()

	m.mu.RLock()
	k := m.versions[m.current]
	m.mu.RUnlock()

	if k == nil {
		m.emit(AuditEvent{Type: EventReject, OK: false, Err: ErrEmptyRing, At: now})
		return nil, ErrEmptyRing
	}
	if k.Expired(now) {
		m.expiredRej.Add(1)
		err := fmt.Errorf("%w: version=%d id=%s 到期时刻=%s 当前=%s",
			ErrKeyExpired, k.Version, k.ID,
			k.ExpiresAt.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
		m.emit(AuditEvent{Type: EventReject, Version: k.Version, OK: false, Err: err, At: now})
		return nil, err
	}

	env, err := sealEnvelope(k, plaintext)
	if err != nil {
		return nil, err
	}
	m.encrypts.Add(1)
	m.versionCounter(m.encVer, k.Version).Add(1)
	m.emit(AuditEvent{Type: EventEncrypt, Version: k.Version, OK: true, At: now})
	return &Sealed{Version: k.Version, KeyID: k.ID, Data: env}, nil
}

// Decrypt 按信封头部记录的版本精确取钥解密。
//
// 不检查该版本是否已到期或已退役：历史数据必须始终可解。只有版本从未保留
// （ErrUnknownVersion）或 GCM 认证失败（ErrDecrypt）才计为解密失败。
// 返回值 version 即信封内版本，调用方可据此与加密时观测到的版本对账。
func (m *Manager) Decrypt(envelope []byte) (plaintext []byte, version int, keyID string, err error) {
	pt, ver, id, openErr := openEnvelope(envelope, func(v int) *VersionedKey {
		m.mu.RLock()
		defer m.mu.RUnlock()
		return m.versions[v]
	})
	if openErr != nil {
		m.decryptFailed.Add(1)
		m.emit(AuditEvent{Type: EventDecrypt, Version: ver, OK: false, Err: openErr})
		return nil, ver, id, openErr
	}
	m.decryptOK.Add(1)
	m.versionCounter(m.decVer, ver).Add(1)
	m.emit(AuditEvent{Type: EventDecrypt, Version: ver, OK: true})
	return pt, ver, id, nil
}

// CurrentVersion 返回当前加密版本号；空环返回 0。
func (m *Manager) CurrentVersion() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current
}

// CurrentKey 返回当前版本密钥指针（不可变，可读元数据与判定时间）。
func (m *Manager) CurrentKey() *VersionedKey {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.versions[m.current]
}

// Version 按版本号取密钥，第二个返回值表示是否保留在环中。
func (m *Manager) Version(version int) (*VersionedKey, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	k, ok := m.versions[version]
	return k, ok
}

// Versions 返回全部保留版本号，按版本升序。
func (m *Manager) Versions() []int {
	m.mu.RLock()
	out := make([]int, 0, len(m.versions))
	for v := range m.versions {
		out = append(out, v)
	}
	m.mu.RUnlock()
	sort.Ints(out)
	return out
}

// RetainedCount 返回环中保留的版本总数。
func (m *Manager) RetainedCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.versions)
}

// Stats 返回计数与版本状态的一致快照。
func (m *Manager) Stats() Stats {
	m.mu.RLock()
	current := m.current
	retained := len(m.versions)
	m.mu.RUnlock()
	return Stats{
		Encrypts:         m.encrypts.Load(),
		DecryptOK:        m.decryptOK.Load(),
		DecryptFailed:    m.decryptFailed.Load(),
		ExpiredRejects:   m.expiredRej.Load(),
		Rotations:        m.rotations.Load(),
		CurrentVersion:   current,
		RetainedVersions: retained,
	}
}

// EncryptVersionCount 返回某版本成功加密的次数（并发安全）。
func (m *Manager) EncryptVersionCount(version int) uint64 {
	m.cntMu.Lock()
	c, ok := m.encVer[version]
	m.cntMu.Unlock()
	if !ok {
		return 0
	}
	return c.Load()
}

// DecryptVersionCount 返回某版本成功解密的次数（并发安全）。
func (m *Manager) DecryptVersionCount(version int) uint64 {
	m.cntMu.Lock()
	c, ok := m.decVer[version]
	m.cntMu.Unlock()
	if !ok {
		return 0
	}
	return c.Load()
}

// versionCounter 取（或惰性创建）某版本的原子计数器。
// cntMu 保护 map 本身；计数器一经取出即无锁使用。
func (m *Manager) versionCounter(mp map[int]*atomic.Uint64, version int) *atomic.Uint64 {
	m.cntMu.Lock()
	defer m.cntMu.Unlock()
	c, ok := mp[version]
	if !ok {
		c = &atomic.Uint64{}
		mp[version] = c
	}
	return c
}

// emit 触发审计钩子；钩子为空时零开销。
func (m *Manager) emit(e AuditEvent) {
	if m.hook != nil {
		m.hook(e)
	}
}
