package token

import (
	"sync"
	"time"
)

// entry 是注册表中的一条记录。
// rev 为 0 表示有效；非 0 为吊销时刻（Unix 纳秒），吊销后永不再变回有效。
type entry struct {
	expire int64 // Unix 纳秒时间戳，0 表示立即失效
	rev    int64
}

// Registry 是并发安全的集中式令牌/会话注册表。
//
// 用 RWMutex 保护一张普通 map：
//   - Check 走 RLock，读路径只有两个原子操作，无写者时读者完全并行；
//   - Revoke/Issue/Purge 走 Lock，单次 map 操作 O(1)（Purge 除外，为 O(n)）；
//   - map 只在持锁期间访问，不存在撕裂读。任一 Check 与任一 Revoke
//     在线性化点上全序排列：Revoke 释放锁之后进入临界区的 Check
//     必然观测到吊销状态，之前的可能成功，二者绝不会交错出中间态。
type Registry struct {
	mu sync.RWMutex
	m  map[string]entry
}

// NewRegistry 创建空注册表。
func NewRegistry() *Registry {
	return &Registry{m: make(map[string]entry)}
}

// now 返回当前 Unix 纳秒时间戳。
func now() int64 { return time.Now().UnixNano() }

// Issue 登记一张令牌。重复 ID 返回 ErrExists，避免静默覆盖把已吊销状态冲掉。
// ttl <= 0 时令牌签发即过期。
func (r *Registry) Issue(id string, ttl time.Duration) error {
	if id == "" {
		return ErrEmptyID
	}
	var exp int64
	if ttl > 0 {
		exp = now() + int64(ttl)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.m[id]; ok {
		return ErrExists
	}
	r.m[id] = entry{expire: exp}
	return nil
}

// Revoke 立即吊销令牌。对不存在或已吊销的 ID 是幂等空操作。
// 吊销一旦释放锁，之后所有 Check 必然返回 false——这是修复
// “吊销后仍能使用”的关键：状态集中存放、由同一把锁裁决，
// 持票人手里的任何副本都无法绕过。
func (r *Registry) Revoke(id string) {
	if id == "" {
		return
	}
	revAt := now()
	r.mu.Lock()
	defer r.mu.Unlock()
	cur, ok := r.m[id]
	if !ok {
		return // 未知 ID：忽略，不凭空造记录
	}
	if cur.rev != 0 {
		return // 已吊销，幂等返回
	}
	cur.rev = revAt
	r.m[id] = cur
}

// Logout 注销会话，语义等同吊销：会话在有效期内被登出后立即不可用。
func (r *Registry) Logout(sessionID string) {
	r.Revoke(sessionID)
}

// Check 校验令牌当前是否可用，返回 false 即必须拒绝。
// at 为当前 Unix 纳秒时间戳，由调用方注入便于测试；传 0 取系统时钟。
//
// 判定顺序：不存在 → 拒绝；已吊销/已登出 → 拒绝；已过期 → 拒绝。
func (r *Registry) Check(id string, at int64) bool {
	if id == "" {
		return false
	}
	if at == 0 {
		at = now()
	}
	r.mu.RLock()
	e, ok := r.m[id]
	r.mu.RUnlock()
	if !ok || e.rev != 0 {
		return false
	}
	return e.expire > at
}

// RemainingUses 报告令牌剩余可用次数：失效令牌恒为 0；
// 有效令牌在到期或被吊销前不限次数（-1）。
func (r *Registry) RemainingUses(id string, at int64) int {
	if !r.Check(id, at) {
		return 0
	}
	return -1
}

// Purge 清理已过期或已吊销的记录，返回清理条数，控制常驻内存。
func (r *Registry) Purge(at int64) int {
	if at == 0 {
		at = now()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	removed := 0
	for k, v := range r.m {
		if v.rev != 0 || v.expire <= at {
			delete(r.m, k)
			removed++
		}
	}
	return removed
}

// Len 返回当前登记的记录数。
func (r *Registry) Len() int {
	r.mu.RLock()
	n := len(r.m)
	r.mu.RUnlock()
	return n
}
