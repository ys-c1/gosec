// Package keyring 做密钥环的有效期、轮换判定与版本化加解密。
//
// 旧版整数谓词 Expired/NeedRotate/Pick 保留原语义；新增的 Manager 面向
// 密钥到期与轮换事故的验收：加密只走当前未到期版本，到期即失败关闭；
// 轮换按寿命阈值在边界（含等值）触发且幂等；旧版本全部保留用于解密
// 历史数据；信封头部携带并认证密钥版本，并发加解密按版本钉住。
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
