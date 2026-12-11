package privdrop

import "strings"

// StepResult 是单步降权的执行记录（含执行后的凭据快照，便于观测与出证）。
type StepResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Err    string `json:"err,omitempty"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
	Groups []int  `json:"groups"`
}

// Result 是一次降权执行的完整记录。
type Result struct {
	Order []string     `json:"order"`
	Steps []StepResult `json:"steps"`
	Final Creds        `json:"final"`
	// Target 是本次执行期望到达的身份（规范化副本）。
	Target Target `json:"target"`
	// OK 表示所有步骤都成功。旧代码吞错时状态可能“看起来完成”，
	// 但这里 OK=false 且每一步的 EPERM 都被保留，验收方可据此拦截。
	OK  bool   `json:"ok"`
	Err string `json:"err,omitempty"`
}

// FirstError 返回第一个失败步骤的错误（无失败返回 nil）。
func (r *Result) FirstError() error {
	if r == nil {
		return nil
	}
	for i := range r.Steps {
		if !r.Steps[i].OK {
			return &StepError{Step: r.Steps[i].Name, Err: stepErrFromString(r.Steps[i].Err)}
		}
	}
	return nil
}

// execConfig 控制执行方式。
type execConfig struct {
	kernel          *Kernel
	continueOnError bool
}

// ExecOption 调整 Execute 的行为。
type ExecOption func(*execConfig)

// WithKernel 注入自定义内核模型（默认 NewKernel）。
func WithKernel(k *Kernel) ExecOption {
	return func(cfg *execConfig) { cfg.kernel = k }
}

// WithContinueOnError 模拟旧链路“步骤失败也继续”的吞错行为：
// 每一步的错误仍被记录，但执行不中断。事故复现用它精确还原
// setuid 成功后 setgroups/setgid 被拒、进程停在特权组里的状态。
func WithContinueOnError() ExecOption {
	return func(cfg *execConfig) { cfg.continueOnError = true }
}

// Execute 按 order 指定的顺序，把 target 的各身份分量经 Kernel 应用到 c，
// 逐步记录结果。它是事故复现与修复路径共用的唯一执行入口，保证两套口径
// 不存在实现分叉。
func Execute(c *Creds, t Target, order []string, opts ...ExecOption) *Result {
	cfg := execConfig{kernel: NewKernel()}
	for _, opt := range opts {
		opt(&cfg)
	}
	if cfg.kernel == nil {
		cfg.kernel = NewKernel()
	}
	nt := t.Normalized()

	res := &Result{Order: append([]string(nil), order...), Target: nt}
	if c == nil {
		res.Err = ErrInvalidTarget.Error()
		return res
	}
	if err := nt.Validate(); err != nil {
		res.Err = err.Error()
		return res
	}

	allOK := true
	var firstErr string
	for _, name := range order {
		step := StepResult{Name: name, UID: c.UID, GID: c.GID, Groups: append([]int(nil), c.Groups...)}
		err := cfg.kernel.Apply(c, name, nt)
		if err != nil {
			step.OK = false
			step.Err = err.Error()
			allOK = false
			if firstErr == "" {
				firstErr = err.Error()
			}
			if !cfg.continueOnError {
				// fail-fast：记录当前快照后停止，保留已应用步骤的状态。
				step.UID, step.GID = c.UID, c.GID
				step.Groups = append([]int(nil), c.Groups...)
				res.Steps = append(res.Steps, step)
				res.Final = *c.Clone()
				res.OK = false
				res.Err = firstErr
				return res
			}
		} else {
			step.OK = true
		}
		step.UID, step.GID = c.UID, c.GID
		step.Groups = append([]int(nil), c.Groups...)
		res.Steps = append(res.Steps, step)
	}

	res.Final = *c.Clone()
	res.OK = allOK
	if !allOK {
		res.Err = firstErr
	}
	return res
}

// Drop 是修复后的标准降权入口：严格按 CanonicalOrder
// （setgroups → setgid → setuid）执行，任一步失败立即返回错误，
// 绝不吞错。成功时最终凭据恰好等于 target。
func Drop(c *Creds, t Target, opts ...ExecOption) (*Result, error) {
	res := Execute(c, t, CanonicalOrder(), opts...)
	if !res.OK {
		return res, res.FirstError()
	}
	return res, nil
}

// LegacyUserFirstDrop 复现题面描述的旧（错误）链路：先 setuid 改用户，
// 再 setgroups/setgid 改组，且改组失败被静默忽略（WithContinueOnError）。
// 返回的 Result 中保留了被吞掉的 EPERM 记录与残留特权状态，供事故模型与
// 验收测试对照。
func LegacyUserFirstDrop(c *Creds, t Target, opts ...ExecOption) *Result {
	legacyOrder := []string{StepSetUID, StepSetGroups, StepSetGID}
	allOpts := append([]ExecOption{WithContinueOnError()}, opts...)
	return Execute(c, t, legacyOrder, allOpts...)
}

// stepErrFromString 把记录在 StepResult 里的错误文本还原为可 errors.Is
// 判定的哨兵错误（执行记录是纯数据，跨 JSON 后也能做语义断言）。
func stepErrFromString(msg string) error {
	switch {
	case msg == "":
		return nil
	case strings.Contains(msg, "EPERM") || strings.Contains(msg, "权限不足"):
		return ErrPermission
	case strings.Contains(msg, "非法的降权目标"):
		return ErrInvalidTarget
	case strings.Contains(msg, "未知的降权步骤"):
		return ErrInvalidStep
	default:
		return &textError{msg: msg}
	}
}

type textError struct{ msg string }

func (e *textError) Error() string { return e.msg }
