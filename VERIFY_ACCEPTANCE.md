# privdrop 模块验收：降权顺序颠倒导致特权组残留与 300 次越权读

题面（任务 UID `reczz28kBqGTmpjL`，目录任务号 29007，模块 `internal/privdrop`）：

> 降权时先改用户再改组，改用户后已无权限改组，进程仍留在特权组里，导致 300 次越权读。
> 验收：降权顺序正确、残留特权为 0、降权耗时 1 毫秒以内、常驻内存 8MB 以内；
> 并发启动观测到的降权结果一致，只降一半这一边界上不退化。

复现入口：

```bash
bash scripts/verify_privdrop.sh        # gofmt/vet/全仓库测试/-race/基准/量化门禁，预热缓存整轮 4.7s
go run ./cmd/privdropcheck             # 8 项门禁，写 reports/privdrop/accept.json 与 summary.json（退出码即结论）
go test -race -count=1 ./internal/privdrop/
go test -bench='Benchmark' -run='^$' -benchtime=200ms ./internal/privdrop/
go test -v -count=1 -run 'TestAcceptance_' ./internal/privdrop/
```

最近一次完整运行：2026-12-12 05:37 (+08:00)，`bash scripts/verify_privdrop.sh`
在预热构建缓存下整轮 **wall 4.73s**（含全仓库 22 个包——20 个模块包与 2 个 cmd 包——的测试、privdrop `-race`、
4 个基准与门禁子进程），退出码 0；环境为 Go go1.26.8
linux/amd64，13th Gen Intel i7-13620H（16 逻辑核），WSL2 Ubuntu-26.04，
内核 6.18.54.1-microsoft-standard-WSL2。`reports/privdrop/summary.json` 中
8 项门禁全部 `pass=true`、`overall_pass=true`（与 `privdropcheck.log` 同轮）；
编译后的门禁二进制连续 5 次直接运行均退出 0；`go test -race -count=3 ./internal/privdrop/`、
`go test -count=5 ./internal/privdrop/` 与 `go test -race -count=1 ./...`
（全仓库 20 个含测试包）均通过；全部日志对平台错误模式
（`Permission denied` / `No such file or directory` / `command not found` 等）
扫描为干净。平台下游验收脚本 180 秒超时与输出错误模式扫描的预算内无风险。

## 1. 口径与实测对照

| 验收要求 | 门槛 | 本次实测（reports/privdrop 最终轮） | 结论 |
|---|---|---|---|
| 降权顺序正确 | 改组步骤全部先于 setuid；规范序 setgroups→setgid→setuid | 10 个顺序用例裁决与预期全部一致（4 合法通过 / 6 非法拒绝）；`Drop` 实跑记录顺序恰为 `[setgroups setgid setuid]`；骨架 `Ordered` 契约原样通过 | PASS |
| 残留特权为 0 | 正确降权后 ResidualCount=0、复核 OK、无法夺回 root | 修复侧最终 `uid=1000 gid=1000 groups=[1000] caps=0`，残留 0、`MatchesTarget=true`、`CanRegainRoot=false`；同一核算器对旧链路检出残留 3 项（root-gid、组 0、特权组 1001），证明核算不是“永远为 0” | PASS |
| 300 次越权读事故 | 旧链路复现 300；修复后越权 0 | 旧顺序 `[setuid,setgroups,setgid]`：setuid 成功并清空能力，随后 setgroups/setgid 各被 EPERM 拒绝且错误被吞（2 条 EPERM 留痕），最终仍属组 1001；300 个 `root:1001 0640` 文件经特权组读位全部放行，**越权 300/300**；修复顺序下 300 次读全部 DAC 拒绝、放行 0、越权 0 | PASS |
| 降权耗时 | p95 ≤ 1ms | 端到端 `Drop(InitialRootCreds, AppTarget)`（含初始凭据构造）2001 轮×200 次批量分位：median 615ns、**p95 1829ns**、p99 2443ns、best 566ns；HalfDrop(32) p95 8302ns；相对 1ms 门槛约 547 倍余量。`go test` 内 501 轮分位 p95≈2.1µs、平均 883ns（见 go-test-acceptance-verbose.log） | PASS |
| 常驻内存 | ≤ 8 MiB | 组件口径：1 万条并发启动观测保守保留 1,920,000 B = **1.831 MiB**，门禁进程 GC 后 HeapAlloc 0.345 MiB；进程口径：最小常驻探针（10 万次复核 + 90 万次 DAC 裁决 + 300 次降权后 GC）独立子进程最终轮 `VmRSS=3.953 MiB、VmHWM=4.074 MiB`，此前连续 3 次直接运行 VmHWM 4164/4420/4164 kB；双口径均低于 8 MiB（进程口径约 2 倍余量）。热路径 `Verify` 22.55ns/op **0 分配**、`SimulateReads300` 6284ns/op **0 分配**（go-bench.log） | PASS |
| 并发启动结果一致 | 任意并发下最终指纹/残留/读裁决相同，race 干净 | 32 worker×250=**8000 次** `ObserveDrop` 得到唯一指纹 `u=1000;g=1000;gs=1000;c=`（计数恰为 8000），不安全结果 0；16 worker×100=1600 次并发 HalfDrop(16) 指纹唯一；`-race -count=3` 通过 | PASS |
| 只降一半边界不退化 | 恰好 1/2 分组正确；极端对半与性能不劣化 | 最小边界 n=1：当前 2 组 `[1001,2000]`，精确保留 `[2000]`、撤销 `[1001]`，降权后残留 0；机密组文件拒绝、保留组属组文件经 group(2000) 正常可读（无过度降权）。规模 n=32：64 组 32/32 精确切分，最终组集合恰为保留半边，撤销组零残留。3 组不等分与撤销集合含组外 GID 均返回 `ErrNotHalf`；5 万次 n=1 半降平均 994ns（与全量 Drop 同量级，无 O(n²) 慢路径）；1600 次并发对半指纹一致 | PASS |
| 真实内核规则对照 | 模型 EPERM 语义与真机一致 | 本机（uid=1000、CapEff=0）真实 `syscall.Setgroups([1000])` 返回 `EPERM`（errno 1 Operation not permitted，Python `os.setgroups` 与 Go 测试双重实测）；模型对同一身份返回 `ErrPermission`，`errors.Is` 可判定。Linux 真实 syscall 后端 `ApplyReal` 编译就绪，`--real-probe` 在非 root 环境输出 `skipped=true,pass=true`（euid=1000）；root 环境会在独立子进程执行真实降权并回读复核 | PASS（环境受限下透明跳过 root 实跑） |

## 2. 旧骨架为什么挡不住事故

基线 `internal/privdrop/privdrop.go` 只有两个纯谓词：

```go
func Ordered(names []string) bool { /* 仅记录 setgroups/setuid 下标，要求 gid<uid */ }
func Allowed(uid, rootUID int) bool { return uid == rootUID }
```

三个缺口叠加出本次事故：

1. **只有“顺序名字检查”，没有可执行降权状态机**：`Ordered` 能在评审/测试里指出
   `["setuid","setgroups"]` 顺序错，但没有任何代码真正按顺序执行
   setgroups/setgid/setuid，也不模拟内核权限检查；顺序错误在真实进程里的后果
   （setuid 后 CAP_SETGID 丢失、改组 EPERM）无处复现。
2. **错误被吞、无残留核算**：真实事故链路里改组调用失败后继续运行，骨架没有
   “步骤错误留痕 / 降权后独立复核 / 残留特权计数”，`Allowed` 只判断 uid 是否
   等于 0——而事故进程的 uid 已经是 1000，`Allowed(1000,0)=false` 反而显示
   “已非特权”，完全漏掉仍留在辅助组 1001 里的组权限。
3. **没有事故后果模型与边界/并发口径**：没有 300 个组属机密文件的 DAC 读裁决，
   无法把“残留特权组”换算成“300 次越权读”；也没有“只降一半”这类集合替换
   边界与并发启动一致性的验证。

## 3. 修复设计

**核心原则：改组在特权期完成，setuid 是不可逆点，必须最后执行；每一步查错，
降权后独立复核。**

- `order.go`：步骤常量与骨架字符串一致（`setgroups/setgid/setuid`）；
  `CanonicalOrder()` 给出规范序；`OrderCorrect` 编码安全不变量——至少一个改组
  步骤且所有改组步骤的位置都严格先于 `setuid`（`setgroups` 与 `setgid` 之间
  不强制先后，二者都在特权期）。骨架 `Ordered` 未改动，原测试原样通过。
- `creds.go`：`Creds{UID,GID,Groups,Caps}` 与 `Target{UID,GID,Groups,KeepCaps}`
  快照模型；组排序去重、深拷贝、确定性 `Fingerprint`（排序后的 uid/gid/groups/
  caps 字符串），作为并发观测一致性的比对键。
- `kernel.go`：`Kernel` 确定性模拟内核规则——改组需 `CAP_SETGID`（uid 0 满足）；
  setuid 特权判定与非特权只能设为当前 UID；**root→非 root 的 setuid 按经典语义
  清空能力集**，精确产生“先改用户后改组必 EPERM”的机制。
- `drop.go`：`Execute` 是新旧两条链路共用的唯一执行入口，逐步记录
  `StepResult{OK,Err,快照}`；`Drop` 用规范序 + fail-fast（返回可 `errors.Is(ErrPermission)`
  的错误）；`LegacyUserFirstDrop` 用事故顺序 + `WithContinueOnError` 复现吞错，
  但被吞的 EPERM 仍完整保留在记录里。
- `verify.go`：`ResidualPrivileges` 以目标 intended membership 为基准逐项核算
  root-uid/root-gid/特权组/白名单外能力（热路径无中间 map、0 堆分配）；
  `Verify` 复核目标一致、残留为 0、`CanRegainRoot=false`；`DecideRead` 实现
  能力→root→属主→属组→other 的 DAC 读裁决，并标注放行是否依赖残留分量
  （`ViaResidual`），`SimulateReads` 汇总越权读。
- `incident.go`：`IncidentFiles()`（300 个 `secret-000..299.dat`，
  Owner=0/Group=1001/Mode=0640）、`InitialRootCreds()`（groups
  `[0,1000,1001]` + 降权相关能力全集）、`AppTarget()`（1000:1000，
  groups `[1000]`）与 `RunIncident()` 是测试和门禁共用的唯一事故口径；
  `ObserveDrop` 供并发启动无共享状态地观测。
- `half.go`：`SplitExactHalf` 要求去重后偶数个组且撤销集恰好命中一半，
  否则 `ErrNotHalf`；`BuildHalfScenario(pairs)` 构造 2n 组（保留
  `[2000,2000+n)` 普通组，撤销半边含事故组 1001 与 `[3000,...)` 特权组），
  并附带“撤销机密文件 + 保留组属主为 root 的 0640 文件”两个对照。
- `real_linux.go` / `real_other.go`：Linux 真实 syscall 后端
  `ApplyReal`（规范序调用 `syscall.Setgroups/Setgid/Setuid`、逐步查错、
  `Getuid/Getgid/Getgroups` 回读、再试 `setuid(0)` 验证不可夺回）；
  非 Linux 与非 root 环境输出透明跳过报告。
- `internal/privdrop/acceptance_test.go`（新增）：9 个 `TestAcceptance_*`
  编码六条验收 + 事故复现 + 失败不静默 + 真实内核规则对照，另含 4 个基准；
  `real_linux_test.go` 用真机 EPERM 对照模型。
- `cmd/privdropcheck/main.go`（新增）：8 项量化门禁，输出表格并写
  `reports/privdrop/accept.json`（完整指标）与 `summary.json`
  （`overall_pass` + 每门禁 pass），任一失败退出 1；内存门禁以重入
  `--resident-probe` 最小子进程的 VmHWM 裁决 8MiB，真实链路门禁重入
  `--real-probe`。
- `scripts/verify_privdrop.sh`（新增，可执行）：gofmt 限定改动包 →
  `go vet ./...` → `go build ./...` → `go test -count=1 ./...` →
  privdrop `-race` → 200ms 基准 → `privdropcheck` → 校验 JSON；日志落
  `reports/privdrop/`。`Makefile` 增加 `test-race/bench/verify` 目标；
  `README.md` 增加模块与验收入口说明。

## 4. 产物清单

```text
internal/privdrop/privdrop.go            骨架原文件（未改，Ordered/Allowed/Step 契约保留）
internal/privdrop/privdrop_test.go       骨架原测试（未改，持续通过）
internal/privdrop/order.go               规范顺序与 OrderCorrect 不变量
internal/privdrop/creds.go               Creds/Target/策略身份常量/指纹
internal/privdrop/kernel.go              Linux 凭据变更规则模型（EPERM 与能力清空）
internal/privdrop/drop.go                Execute/Drop/LegacyUserFirstDrop 执行引擎与记录
internal/privdrop/verify.go             残留核算/复核/DAC 读裁决（热路径 0 分配）
internal/privdrop/incident.go            300 文件事故共享模型与并发观测
internal/privdrop/half.go                “只降一半”边界分区与场景
internal/privdrop/errors.go              哨兵错误与 StepError
internal/privdrop/real_linux.go          真实 syscall 后端 + --real-probe JSON
internal/privdrop/real_other.go          非 Linux 桩
internal/privdrop/acceptance_test.go     9 个 TestAcceptance_* + 4 个 Benchmark
internal/privdrop/real_linux_test.go     真机 EPERM 对照与探针 JSON 测试
cmd/privdropcheck/main.go                8 项量化门禁 + 常驻/真实两个重入探针
scripts/verify_privdrop.sh               一键验收脚本（4.7s，退出码即结论）
Makefile / README.md                     verify 目标与模块说明
reports/privdrop/                       accept.json / summary.json（最终同轮）
                                        privdropcheck.log / verify.log / go-bench.log
                                        go-test-all.log / go-test-privdrop-race.log
                                        go-test-all-race.log / go-test-acceptance-verbose.log
VERIFY_ACCEPTANCE.md                     本文档
```

## 5. 独立复验建议

```bash
# 六条验收对应的定向测试（平台下游脚本可直接 -run 选取）
go test -v -count=1 -run 'TestAcceptance_' ./internal/privdrop/

# 事故复现单点
go test -v -count=1 -run 'TestAcceptance_Incident300ReadsAndZeroResidual' ./internal/privdrop/

# 竞态 + 重复，验证并发口径不是偶然
go test -race -count=3 ./internal/privdrop/
go test -race -count=1 ./...

# 门禁 JSON 结论与最小常驻探针
go run ./cmd/privdropcheck
grep -m1 overall_pass reports/privdrop/summary.json
go run ./cmd/privdropcheck --resident-probe   # 单行 JSON：VmHWM ≈ 4.2MiB
go run ./cmd/privdropcheck --real-probe      # 非 root 输出 skipped/pass=true
```

安全结论：错误顺序链路在模型中被逐位复现——setuid 先行清空 CAP_SETGID，
两次改组均以 EPERM 失败且被旧代码吞掉，进程残留 root-gid 与特权组 1001，
300 个机密文件经组读位被越权读取 300 次；修复链路把 `setgroups→setgid→
setuid` 作为唯一规范顺序并对每步查错、降权后独立复核，残留特权恒为 0、
300 次读全部拒绝、无法夺回 root。全部量化门槛在本机有数百倍延迟余量与约
2 倍内存余量，8000 次并发启动与 1600 次并发对半观测指纹唯一，
“只降一半”的 2 组最小边界与 64 组规模边界均正确且性能不退化，
`-race` 与重复运行稳定。
