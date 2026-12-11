// Package token 做令牌有效期与吊销检查。
package token

// Token 是一张令牌（纯值，保留以兼容既有调用方）。
type Token struct {
	ID      string
	Expire  int
	Revoked bool
}

// Valid 判断令牌是否可用。
func Valid(t Token, now int) bool {
	if t.Revoked || t.Expire <= 0 {
		return false
	}
	return now < t.Expire
}

// Purge 返回可清理的过期令牌数。
func Purge(ts []Token, now int) int {
	n := 0
	for _, t := range ts {
		if !Valid(t, now) {
			n++
		}
	}
	return n
}
