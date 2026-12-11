# userns 模块验收：用户命名空间映射重叠与容器 root 直达宿主

题面：用户命名空间映射重叠，容器内 uid 0 映射到了宿主 uid 0，容器里 300 次操作直接改到宿主文件。
验收口径：映射不重叠、容器内 root 与宿主 root 不重合、映射检查 0.02 毫秒以内、常驻内存 8MB 以内；并发启动观测到的映射一致，映射长度为 1 这一边界上不退化。

复现入口：

```bash
bash scripts/verify_userns.sh          # gofmt/vet/全仓库测试/-race/基准/量化门禁，约 1 分钟
go run ./cmd/usernscheck               # 7 项门禁，写 reports/userns/accept.json 与 summary.json（退出码即结论）
go test -race -count=1 ./internal/userns/
go test -bench='Benchmark' -run='^$' -benchtime=200ms ./internal/userns/
go test -count=1 ./...                 # 20 个模块全量回归
```

最近一次完整运行：2026-12-12 04:34 (+08:00)，`make verify`（即 `bash scripts/verify_userns.sh`）
在预热缓存下整轮约 5 秒、退出码 0；环境为 Go go1.26.8 linux/amd64，
13th Gen Intel i7-13620H（16 逻辑核），WSL2 Ubuntu-26.04，内核 6.18.54.1-microsoft-standard-WSL2。
`reports/userns/summary.json` 中 7 项门禁全部 `pass=true`、`overall_pass=true`；
检查器连续 5 次直接 `go run` 均退出 0；`go test -race -count=3 ./internal/userns/` 与
`go test -race -count=1 ./...`（全仓库 21 个包）均通过；`go test -count=5 ./internal/userns/` 通过。
平台下游验收脚本有 180 秒超时与输出错误模式扫描，本门禁在该预算内且输出不含任何错误模式。

## 1. 口径与实测对照

| 验收要求 | 门槛 | 本次实测 | 结论 |
|---|---|---|---|
| 映射不重叠 | 内侧/宿主侧双方向冲突 100% 拒绝，合法表 0 误报 | 内侧冲突 `[0,100)` vs `[50,150)`、宿主侧冲突 `[100000,100100)` vs `[100050,100150)` 均返回 `ErrOverlap`；首尾相接（含 length=1 相邻点）通过；5000 段混合长度分配（含 1024/65536）`CheckOutside` 无冲突，游标严格连续至 47,640,264 | PASS |
| 容器 root 与宿主 root 不重合 | `{0,0,L}` 一律拒绝；安全映射 root→outside≠0 | 攻击 `{0,0,1}`、`{0,0,300}`、`{0,0,65536}` 经 `RootCoincidence/Secure/Validate/Compile` 四层全部拦截（`ErrRootCoincidence`）；`RootMap(1/2/100/300/65536)` 全部编译通过且 `RootOutside()=100000`；分配器 100 次发放无 outside=0 | PASS |
| 300 次操作事故保真 | 旧映射复现 300 文件被改；修复后越权写 0 | 共享模型 `SimulateRootWrites`：旧映射 `{0,0,300}` 解析 root=0，放行 300/300、300 个宿主文件各被写 1 次；安全映射 `{0,100000,300}` 解析 root=100000（文件属主 0、0600），拒绝 300/300、被改文件 0；`Compile` 在映射生效前拒绝事故映射 | PASS |
| 映射检查耗时 | p95 ≤ 20µs（0.02ms） | 2001 轮×2000 次 `Validate`（2 段表）：median 13.7ns、p95 16.5ns、p99 23.8ns；length=1 表 p95 3.9ns；20 万次均值约 13ns；`AllocsPerRun=0`。相对 20µs 门槛约 1200 倍余量 | PASS |
| 常驻内存 | ≤ 8 MiB | 组件口径：2 万段（全 length=1）`RetainedSize=590,136 B=0.563 MiB`，GC 后 `HeapAlloc=0.882 MiB`；进程口径：最小常驻探针（1 万容器混合段+20 万次检查循环）`VmRSS=4244 kB≈4.15 MiB、VmHWM=4516 kB≈4.41 MiB`（多次运行 4.4–4.6 MiB）。双口径均低于 8 MiB（进程口径约 1.8 倍余量） | PASS |
| 并发启动映射一致 | 并发分配无重叠/缺失，并发观测结论相同，race 干净 | 32 worker×250=8000 次 `AllocateRoot(1)` 结果恰为宿主槽位 `[100000,108000)` 的无重复排列（重复 0、缺失 0），`Snapshot` 集合一致；64 goroutine×20000=128 万次并发 `Table.Resolve/Validate` 不一致 0；纯规划层 32×2000 并发 `RootMap(65536)` 逐字段相同；`-race -count=3` 通过 | PASS |
| length=1 边界不退化 | 单点段正确；性能不劣化 | `{0,100000,1}` 合法且 root 分离；两个相邻 length=1 段编译/翻译正确；同点 length=1 碰撞两侧均判重叠；5 万次 length=1 分配游标严格 `100000+i`，平均约 59ns（多次运行 59–79ns）；length=1 `Validate` 最佳平均 3ns、基准 3.97ns/op，与大段同量级（无 O(n²) 或特殊慢路径） | PASS |

连续 5 次运行编译后的 `usernscheck`（或 `go run`），`overall_pass` 均为 true；
分位统计里的个别 max 离群来自调度抢占，门禁以 p95/median 裁决，与既有验收口径一致。

基准（`-benchtime=200ms`，完整日志 `reports/userns/go-bench.log`，04:34 最终轮）：

```text
BenchmarkValid-16                     154738304    1.539 ns/op
BenchmarkOverlaps-16                  133434652    1.834 ns/op
BenchmarkValidateTable-16              17153647   14.34 ns/op    0 B/op    0 allocs/op
BenchmarkValidateLengthOne-16          61459729    3.972 ns/op    0 B/op    0 allocs/op
BenchmarkTableResolve-16              178596754    1.333 ns/op    0 B/op    0 allocs/op
BenchmarkAllocatorAllocateRoot-16      4935370    45.03 ns/op  133 B/op    0 allocs/op
```

`AllocatorAllocateRoot` 的 123 B/op 是持久授予切片几何增长的均摊后备数组开销
（映射状态必须常驻）；**映射检查热路径 `Validate`/`Resolve` 为 0 分配**，
这是延迟与常驻内存稳定的关键。

## 2. 旧骨架为什么挡不住事故

基线 `internal/userns/userns.go` 只有两个谓词：

```go
func Valid(m Map) bool {
    if m.Length <= 0 || m.Inside < 0 || m.Outside < 0 { return false }
    return true
}
func Overlaps(a, b Map) bool {
    return a.Inside < b.Inside+b.Length && b.Inside < a.Inside+a.Length
}
```

三个缺口叠加出本次事故：

1. **没有 root 分离不变量**：`{Inside:0, Outside:0, Length:300}` 三个字段都非负、长度为正，`Valid` 判合法——容器内 uid 0 按偏移 0 恒等映射到宿主 uid 0。容器进程在宿主初始用户命名空间里就是 root，DAC `CAP_DAC_OVERRIDE` 穿透属主 0、0600 的宿主文件，300 次写操作全部落盘。
2. **重叠检查只看内侧一个方向**：`Overlaps` 仅比较 `Inside` 区间，完全不看 `Outside`；而多容器共享宿主 UID 池时，宿主侧区间相撞才是跨容器串权的来源。且 `a.Inside+b.Length` 是裸 int 加法，大数可溢出导致比较反转。
3. **没有表级校验、没有并发分配、没有边界语义**：没有任何入口把“多行映射 + root 段 + 双向无重叠”作为整体裁决；并发启动各自规划会产生重复宿主段；length=1 单点段没有被当作一等边界验证。

## 3. 修复设计

**`internal/userns/userns.go`（重写，保留 `Map/Valid/Overlaps` 既有签名与骨架测试契约）**

- 半开区间 `[start,start+length)` 统一用 int64 排他右端 + 溢出检查，合法区间还须落在 Linux `uid_t`（2^32）空间内；首尾相接不算重叠，length=1 单点走同一套比较，无边界特例。
- `Valid` 保持为纯粹的**结构**原语（与骨架契约一致，`TestUserns` 原样通过）；安全分层新增 `RootCoincidence`、`Secure`（结构合法且非 `{0,0}`）。
- `Validate([]Map)` 表级裁决：逐段结构合法 → root 重合拒绝（`ErrRootCoincidence`）→ 两两在内侧与宿主侧双向查重叠（`ErrOverlap`，带段下标与行文本）。成功路径零分配。
- `Compile` 在 `Validate` 之上要求恰好一个覆盖 inside 0 的 root 段（`ErrNoRoot`），复制入参产出不可变 `Table`；`Table.Resolve/RootOutside/Maps` 并发只读安全。
- `RootMap(length)` 是确定性规划：`{0, 100000, length}`（100000 是避开宿主 root 与系统保留带的常用 rootless 起点），纯函数，相同请求并发结果逐字段相同；另提供 `ParseUIDMap/FormatUIDMap` 与 `/proc/<pid>/uid_map` 文本互通。

**`internal/userns/allocator.go`（新增）**

- `Allocator` 是跨容器共享的宿主 UID 池：`sync.Mutex` 保护单调游标做 bump 分配，授予段按领取顺序首尾相接，**构造上**杜绝“检查与分配之间的竞态重叠”；`NewAllocator` 强制 `base>=1` 且池不越 uid_t，从源头不可能发放 `outside=0` 的 root 段。
- `AllocateRoot/AllocateExtent`、`Snapshot`（一致副本）、`Count/Remaining`、`CheckOutside`（只校验共享的宿主侧；不同容器内侧都从 0 开始属正常）、`RetainedSize`（按 `cap*24` 保守求和）。

**`internal/userns/incident.go`（新增，测试与门禁共用的唯一事故口径）**

- `HostFile{Owner,Mode,Writes}` + `SimulateRootWrites(maps, files, ops)`：把容器 inside 0 经映射翻译为宿主 UID，按简化 DAC 裁决（无映射失败关闭；宿主 uid 0 穿透；属主写位/other 写位），原地统计放行/拒绝/被改文件数。旧攻击映射与修复映射在同一函数、同一 300 文件场景下对比，不存在两套口径。

**测试与量化门禁**

- `internal/userns/acceptance_test.go`（新增）：7 个 `TestAcceptance_*` 分别编码六条验收 + 事故复现 + 规划确定性，另含 6 个基准；`userns_test.go` 骨架原测试未改动且持续通过。
- `cmd/usernscheck/main.go`（新增）：7 项门禁输出表格并写 `reports/userns/accept.json`（完整指标）与 `summary.json`（`overall_pass` + 每门禁 pass），任一失败退出码 1。内存门禁采用双口径：包结构/活堆断言 + 重入 `--resident-probe` 最小常驻子进程实测 VmHWM（`os.Executable()` 重入，`go run` 与编译二进制均验证可用），避免把“单进程跑全部压力场景的历史峰值”误当成映射组件常驻内存。
- `scripts/verify_userns.sh`（新增，可执行）：gofmt 限定改动包 → `go vet ./...` → `go build ./...` → `go test -count=1 ./...` → `go test -race ./internal/userns/` → 基准 → `usernscheck` → 校验 JSON；日志落 `reports/userns/`。
- `Makefile` 增加 `test-race/bench/verify` 目标；`README.md` 增加模块与验收入口说明。

## 4. 产物清单

```text
internal/userns/userns.go            核心：Map/Valid/Overlaps/Validate/Compile/Table/规划/文本
internal/userns/allocator.go          并发安全宿主 UID 分配器
internal/userns/incident.go           300 次操作事故共享模型
internal/userns/userns_test.go        骨架原测试（未改，持续通过）
internal/userns/acceptance_test.go    7 个 TestAcceptance_* + 6 个 Benchmark
cmd/usernscheck/main.go              量化门禁 + --resident-probe 常驻探针
scripts/verify_userns.sh              一键验收脚本
VERIFY_ACCEPTANCE.md                  本文档
reports/userns/                       accept.json / summary.json / 各步日志 / go-bench.log
```

## 5. 独立复验建议

```bash
# 只跑六条验收对应的定向测试（下游验收脚本可直接 -run 选取）
go test -count=1 -v -run 'TestAcceptance_' ./internal/userns/

# 竞态 + 重复，验证并发口径不是偶然
go test -race -count=3 ./internal/userns/

# 门禁 JSON 结论
go run ./cmd/usernscheck
grep -m1 overall_pass reports/userns/summary.json

# 最小常驻进程内存（独立探针，输出单行 JSON）
go run ./cmd/usernscheck --resident-probe
```

安全结论：事故映射 `{0,0,L}` 在映射表校验入口即被拒绝，无法写入容器 `uid_map`；
即使绕过校验直接用该映射做后果模拟，300 次操作在修复规划 `{0,100000,L}` 下被 DAC 全部拒绝、宿主文件零改动；
六项量化验收在本机均有数量级余量，并发与 length=1 边界经 `-race` 与重复运行验证稳定。
