// Package keyring 做密钥环有效期与轮换判定。
package keyring

// Key 是一把密钥。
type Key struct {
	ID      string
	Version int
	Expire  int
}

// Expired 判断是否过期。
func Expired(k Key, now int) bool {
	if k.Expire <= 0 {
		return true
	}
	return now >= k.Expire
}

// NeedRotate 判断是否该轮换：剩余寿命低于比例。
func NeedRotate(k Key, now, ratio int) bool {
	if k.Expire <= 0 || ratio <= 0 {
		return true
	}
	left := k.Expire - now
	return left*100 <= k.Expire*ratio
}

// Pick 返回未过期中版本最高的密钥下标。
func Pick(ks []Key, now int) int {
	best := -1
	for i, k := range ks {
		if Expired(k, now) {
			continue
		}
		if best < 0 || k.Version > ks[best].Version {
			best = i
		}
	}
	return best
}
