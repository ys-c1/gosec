# seccomp：参数级系统调用过滤（internal/seccomp + cmd/seccompd）

事故：过滤规则只按调用名建索引（`Index`/`Decide` 把 `[]Rule` 压成
`map[string]Rule`），`mount` 只要有一条按名规则，任何参数组合都直接命中放行，
一个月内放过 **1200 次越权挂载**（bind / remount / move、非法文件系统、
越界目标）。

修复：规则增加参数约束，编译成不可变 `Policy`，判定先按调用名取规则组，
再按书写顺序逐条比较参数，首条命中即返回；没有规则命中时走**默认拒绝**。
旧 `Index`/`Decide` 保留且标注 `Deprecated`，行为不变以免破坏既有调用方。

```go
p, err := seccomp.Compile([]seccomp.Rule{
    // 任一禁止标志置位即拒绝，必须写在放行规则之前。
    {Call: "mount", Allow: false, Args: []seccomp.ArgMatch{
        {Index: 3, Op: seccomp.OpAnyBits, Value: msBIND | msREMOUNT | msMOVE},
    }},
    // 只放行：目标 <= 4096、ext4、且不带任何禁止标志。
    {Call: "mount", Allow: true, Args: []seccomp.ArgMatch{
        {Index: 0, Op: seccomp.OpLe, Value: 4096},
        {Index: 2, Op: seccomp.OpEq, Value: fsExt4},
        {Index: 3, Op: seccomp.OpNoBits, Value: msBIND | msREMOUNT | msMOVE},
    }},
    {Call: "read", Allow: true}, // 只按名字匹配：Args 留空
})

e := seccomp.NewEnforcer(p)
err = e.Check("mount", args) // nil=放行；否则 errors.Is(err, seccomp.ErrDenied)
e.Replace(newP)              // 热更新：原子换策略，并发判定不撕裂
```

验收演示（退出码即结论）：

```bash
go run ./cmd/seccompd
```

| 项目 | 预算 | 实测 |
| --- | --- | --- |
| 越权挂载 | 0 | 1200 次越权尝试全部拒绝，放行 0 |
| 参数级规则 | 生效 | 同调用名按 target/fstype/flags 分流；`<=4096` 边界含等于 |
| 未命中规则 | 不退化 | 未知名与参数不命中都落回默认拒绝（EPERM），`Matched=false` |
| 单次判定 | < 0.02ms | ~9–14ns（零分配，预算的千分之一以内） |
| 常驻内存 | < 16MB | 1 万条参数规则 `Policy` ~1.5MB，进程 HeapInuse ~2.5MB |
| 并发一致 | 无撕裂 | 5 万轮热更新期间撕裂判定 0 次；8 万次并发 Check 计数无丢失 |

## 设计要点

- `seccomp.go`：`Rule`/`ArgMatch`/`Op`（`Eq/Ne/Lt/Le/Gt/Ge/MaskEq/HasBits/
  NoBits/AnyBits`），`MaxArgs=6`；旧 `Index`/`Decide` 标注 Deprecated。
- `policy.go`：`Compile` 做失败即关闭的默认拒绝，并在编译期拒绝所有会
  “悄悄放宽”的输入：空调用名、负 errno、参数下标越界/重复、`OpAny` 零值、
  空掩码、`MaskEq` 取值越出掩码。`Policy.Decide/Evaluate` 只读、零分配。
- `enforcer.go`：`Enforcer` 用 `atomic.Pointer[Policy]` 承载策略，判定无锁，
  放行/拒绝计数用原子量，审计钩子可在热路径上装卸；无策略时一律拒绝。
- 语义边界：
  - 参数个数不足时引用到的约束**不成立**（不把“没给”当成“满足”）；
  - 同一调用名多条规则首条命中，先拒绝后放行是安全写法；
  - `Args` 为空 = 只按名字匹配，这是显式选择，不会被 `OpAny` 零值偶然触发。

测试：`internal/seccomp/acceptance_test.go`（事故复现、各运算边界、未命中、
并发、热更新、时延、内存、审计、编译期拒绝非法规则）；
`bench_test.go`（命中/拒绝/未命中/边界基准）。
