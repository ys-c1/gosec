//go:build linux

// Package service 是“启动后只保留白名单能力”的示例常驻进程。
//
// 它把 capconf 的收敛与校验放到一条真实的启动路径上：
//
//	New(opts)         解析配置、构造白名单与守卫（不碰内核能力）
//	Boot()            启动时收敛一次能力，之后任何时刻的能力都必须落在白名单内
//	Handle(request)   每处理一个请求做一次零分配能力校验（热路径）
//
// Boot 必须在任何业务 goroutine 起来之前调用：capability 是 per-thread
// 属性，收敛时用 AllThreadsSyscall 保证所有已有线程一起生效，但之后再
// 新建的线程会从创建者继承能力位图，因此“启动期收敛 + 运行期校验”是
// 唯一可靠的组合。
package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"gosec/internal/cap"
	"gosec/internal/capconf"
)

// Config 是进程配置。
type Config struct {
	// Whitelist 是允许保留的能力，逗号/空白分隔的名称或编号。
	// 为空表示“不保留任何能力”，这是合法配置，不是“不限制”。
	Whitelist string `json:"whitelist"`
	// RingCap 是违规环形日志容量，默认 16。
	RingCap int `json:"ringCap"`
	// KeepBounding 保留边界集中白名单之外的能力（不推荐）。
	KeepBounding bool `json:"keepBounding"`
}

// Options 是启动参数。
type Options struct {
	Config Config
	// LastCap 覆盖能力上限，测试用；0 表示读内核。
	LastCap int
	// SkipBoot 只构造不收敛，供“收敛前必须报违规”的对照测试使用。
	SkipBoot bool
}

// Request 是一次请求。
type Request struct {
	ID int `json:"id"`
}

// Response 是一次请求的应答。
type Response struct {
	ID      int    `json:"id"`
	Allowed bool   `json:"allowed"`
	Excess  string `json:"excess,omitempty"`
}

// ErrNotBooted 表示未完成启动收敛就尝试服务。
var ErrNotBooted = errors.New("service: 未完成启动收敛")

// ErrNotAllowed 表示请求被能力校验拒绝：进程当前持有白名单之外的能力，
// 已不再可信，拒绝继续服务。
var ErrNotAllowed = errors.New("service: 当前能力超出白名单，拒绝服务")

// Service 是一个受能力白名单保护的常驻进程模型。
type Service struct {
	allow        cap.Mask
	last         int
	keepBounding bool

	mu      sync.RWMutex
	booted  bool
	bootRes *capconf.Result
	ring    []capconf.Violation
	ringAt  int
	ringN   uint64

	checks   uint64
	passed   uint64
	rejected uint64
	reqs     uint64
}

// New 按配置构造 Service，并在未设置 SkipBoot 时完成启动收敛。
func New(opts Options) (*Service, error) {
	allow, err := cap.Parse(opts.Config.Whitelist)
	if err != nil {
		return nil, fmt.Errorf("service: 白名单非法: %w", err)
	}
	last := opts.LastCap
	if last <= 0 || last >= cap.MaskBits {
		last = capconf.KernelLastCap()
	}
	ringCap := opts.Config.RingCap
	if ringCap <= 0 {
		ringCap = 16
	}
	s := &Service{
		allow:        allow,
		last:         last,
		keepBounding: opts.Config.KeepBounding,
		ring:         make([]capconf.Violation, ringCap),
	}
	if !opts.SkipBoot {
		if _, err := s.Boot(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Boot 收敛能力并记录启动结果。幂等：重复调用只会重新收敛/校验。
func (s *Service) Boot() (*capconf.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := capconf.Default(s.allow)
	cfg.KeepBounding = s.keepBounding
	res, err := capconf.Apply(capconf.Options{Config: cfg, LastCapOverride: s.last})
	if err != nil {
		return nil, err
	}
	s.booted = true
	s.bootRes = res
	return res, nil
}

// Allow 返回当前白名单。
func (s *Service) Allow() cap.Mask { return s.allow }

// Booted 返回是否已完成启动收敛。
func (s *Service) Booted() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.booted
}

// BootResult 返回启动收敛结果（只读快照）。
func (s *Service) BootResult() *capconf.Result {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bootRes
}

// Handle 处理一个请求：先做零分配能力校验，再返回结果。
// 校验失败时记录违规并返回 ErrNotAllowed，绝不“带病继续服务”。
//
// 热路径只走 capconf.Check（单次 capget，实测约 150ns），覆盖本进程实际
// 持有的全部能力。边界集由启动时的完整校验与低频 Audit 负责。
func (s *Service) Handle(req Request) (Response, error) {
	s.mu.RLock()
	booted := s.booted
	s.mu.RUnlock()
	if !booted {
		return Response{ID: req.ID}, ErrNotBooted
	}
	excess, err := capconf.Check(s.allow)
	if err != nil {
		return Response{ID: req.ID}, err
	}
	s.mu.Lock()
	s.reqs++
	s.checks++
	if excess == 0 {
		s.passed++
		s.mu.Unlock()
		return Response{ID: req.ID, Allowed: true}, nil
	}
	s.rejected++
	s.ringN++
	s.ring[s.ringAt] = capconf.Violation{Excess: excess, Count: s.ringN}
	s.ringAt = (s.ringAt + 1) % len(s.ring)
	s.mu.Unlock()
	return Response{ID: req.ID, Allowed: false, Excess: excess.String()}, ErrNotAllowed
}

// Audit 做一次完整审计（实际能力 + 边界集 + 环境集）。供热路径之外的
// 低频巡检使用。
func (s *Service) Audit() (cap.Mask, cap.Mask, error) {
	return capconf.CheckStrict(s.allow, capconf.WithLastCap(s.last))
}

// Stats 是运行期计数。
type Stats struct {
	Requests uint64 `json:"requests"`
	Checks   uint64 `json:"checks"`
	Passed   uint64 `json:"passed"`
	Rejected uint64 `json:"rejected"`
}

// Stats 返回累计计数。
func (s *Service) Stats() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Stats{Requests: s.reqs, Checks: s.checks, Passed: s.passed, Rejected: s.rejected}
}

// Violations 返回最近的违规。
func (s *Service) Violations() []capconf.Violation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]capconf.Violation, 0, len(s.ring))
	for i := 0; i < len(s.ring); i++ {
		v := s.ring[(s.ringAt+i)%len(s.ring)]
		if v.Count != 0 {
			out = append(out, v)
		}
	}
	return out
}

// MarshalJSON 便于报告直接嵌入。
func (s *Service) MarshalJSON() ([]byte, error) {
	type view struct {
		Allow      string              `json:"allow"`
		LastCap    int                 `json:"lastCap"`
		Booted     bool                `json:"booted"`
		Stats      Stats               `json:"stats"`
		Violations []capconf.Violation `json:"violations"`
	}
	return json.Marshal(view{
		Allow:      s.allow.String(),
		LastCap:    s.last,
		Booted:     s.Booted(),
		Stats:      s.Stats(),
		Violations: s.Violations(),
	})
}
