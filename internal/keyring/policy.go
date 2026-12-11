package keyring

import "time"

// Year 按 365 天计的一年时长。事故场景里的“旧密钥用满 2 年”对应 TwoYears=730 天，
// 用固定时长而不是日历跨年，保证阈值边界可以用整数时长精确构造。
const Year = 365 * 24 * time.Hour

// TwoYears 是题面中的密钥满寿命：2 × 365 天。
const TwoYears = 2 * Year

// Policy 描述数据加密密钥的寿命与轮换触发点。
//
// 边界口径与旧版整数谓词 Expired/NeedRotate 保持一致：年龄到达阈值的那一刻
// 即判定成立（含恰好相等，age >= 阈值）。因此“寿命恰好在阈值这一边界上”
// 时轮换一定触发；触发后当前版本切换，重复检查不会再生成版本，行为不退化。
type Policy struct {
	// Lifetime 是一把密钥从创建到到期的总寿命。零值规整为 TwoYears。
	Lifetime time.Duration

	// RotateAge 是“到龄即轮换”的年龄阈值：年龄达到该值（含恰好相等）时
	// RotateIfDue 生成新版本。零值或超出 Lifetime 时规整为 Lifetime，
	// 即到期才轮换——这正是事故中“旧密钥已用满 2 年才触发轮换”的反模式。
	RotateAge time.Duration
}

// DefaultPolicy 返回题面验收采用的策略：寿命 2 年，在剩余寿命 10%
// （已用 90% = 657 天）时轮换，距到期还留 73 天重叠窗口。
func DefaultPolicy() Policy {
	return Policy{
		Lifetime:  TwoYears,
		RotateAge: RotateAgeFromRemainingPercent(TwoYears, 10),
	}
}

// RotateAgeFromRemainingPercent 按“剩余寿命百分比”计算轮换年龄。
//
// remainingPercent 是轮换触发时允许剩余的寿命占比：传 10 表示剩余 10%
// （已用 90%）时轮换。全部用整数时长运算，2 年 × 90% 这类整除场景
// 边界精确到纳秒，不存在浮点误差导致的边界漂移。
func RotateAgeFromRemainingPercent(lifetime time.Duration, remainingPercent int) time.Duration {
	if lifetime <= 0 {
		lifetime = TwoYears
	}
	switch {
	case remainingPercent <= 0:
		// 剩余 0%：到期才轮换。
		return lifetime
	case remainingPercent >= 100:
		// 剩余 100%：刚创建就到轮换点，交由 Normalize 夹到合法区间。
		return 0
	default:
		remaining := lifetime * time.Duration(remainingPercent) / 100
		return lifetime - remaining
	}
}

// Normalize 返回字段落在合法区间内的策略副本。
func (p Policy) Normalize() Policy {
	q := p
	if q.Lifetime <= 0 {
		q.Lifetime = TwoYears
	}
	if q.RotateAge <= 0 || q.RotateAge > q.Lifetime {
		q.RotateAge = q.Lifetime
	}
	return q
}

// RotationDue 判断年龄 age 是否到达轮换阈值（age >= RotateAge，边界等值触发）。
func (p Policy) RotationDue(age time.Duration) bool {
	q := p.Normalize()
	return age >= q.RotateAge
}

// ExpiredAt 判断年龄 age 是否到达寿命终点（age >= Lifetime）。
// 与旧版 Expired(Key{Expire:E}, now) 的 now >= E 同口径：到期那一刻即不可用。
func (p Policy) ExpiredAt(age time.Duration) bool {
	q := p.Normalize()
	return age >= q.Lifetime
}

// DueAt 判断时刻 now 相对创建时刻 created 的年龄是否已到轮换点。
func (p Policy) DueAt(created, now time.Time) bool {
	return p.RotationDue(now.Sub(created))
}
