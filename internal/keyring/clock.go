package keyring

import (
	"sync"
	"time"
)

// 本文件提供时间来源抽象：到期与轮换边界全部经过 Clock 取时，
// 验收回放用 ManualClock 把“两年寿命、阈值边界”压缩成瞬间完成的确定性场景。

// Clock 是时间来源抽象。
type Clock interface {
	Now() time.Time
}

// SystemClock 使用墙上时钟，生产与并发压测使用。
type SystemClock struct{}

// Now 返回当前时间。
func (SystemClock) Now() time.Time { return time.Now() }

var _ Clock = SystemClock{}

// ManualClock 是并发安全的手工时钟，测试与验收回放使用。
type ManualClock struct {
	mu sync.Mutex
	t  time.Time
}

// NewManualClock 以 start 为初始时间创建手工时钟。
func NewManualClock(start time.Time) *ManualClock {
	return &ManualClock{t: start}
}

// Now 返回当前设定时间。
func (c *ManualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// Set 直接设定时间并返回设定后的值。
func (c *ManualClock) Set(t time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
	return c.t
}

// Advance 向前推进 d（d 为负表示回退），返回推进后的时间。
func (c *ManualClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
	return c.t
}
