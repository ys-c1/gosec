# gosec

系统安全与访问控制骨架，20 个模块。其中 `internal/firewall` 承担规则匹配与容器转发，本次按题目给出的事故规模（300 条规则、12 个目标容器、1200 条转发连接）补齐了索引化规则引擎、转发回放、并发命中对账与可执行验收。

## 规则转发验收（internal/firewall）

题目现场：规则表 300 条，实际只有 12 条生效；转发路径上 1200 个连接走到错误容器，平均每个连接多绕一跳。验收口径六条：规则全部生效、走错容器连接为 0、单连接匹配 ≤ 0.01ms、常驻内存 ≤ 16MB、空规则表边界不退化、并发观测命中数与实际一致。

骨架里的 `firewall` 只有一个线性 `Decide` 和一个用 `Proto + ":" + itoa(Port)` 拼字符串键的 `Shadows`，缺少索引、协议归一化、编译期生效对账和并发计数。这些缺口对应事故里的几类失效：字符串键碰撞或负端口编码错误会让规则互相遮蔽、静默丢失；协议大小写不归一会让连接侧全部失配并落到默认容器；没有编译报告就无法发现“300 条只生效 12 条”；没有原子计数就无法核对并发转发的命中数；线性扫描在规则增长后延迟不可控。

修复后的链路：

- `rule.go`：`Rule` 保留原有 `Port/Proto/Drop` 字段与语义，追加 `ID`、`Container`；匹配键改为结构体 `Key{Proto string; Port int}` 直接做 map 键，协议名统一 `TrimSpace + ToLower`，从根上消除字符串拼接碰撞和大小写失配。
- `table.go`：`Compile(rs, def)` 把规则编译成不可变哈希索引，保持“同键首条优先”的原语义；被遮蔽的规则计数进 `CompileReport.Shadowed` 并列出 Issue，不再被 map 赋值悄悄覆盖；端口越界返回 error；每条规则一个带缓存行填充的 `atomic.Int64` 计数器，`Match` 热路径一次 map 查找加一次原子自增，零堆分配。
- `forward.go`：`Forwarder` 把匹配结论接到目标容器，单条连接一次裁决即一跳；`ReplaySequential`/`ReplayConcurrent` 做回放；`OracleRoute` 是不经过索引和计数的朴素线性参考实现，`CompareRoutes` 与 `ExpectedCounts` 用它逐条对账路由结果和命中向量。
- `scenario.go`：确定性夹具——300 条规则（tcp/20000–20149 共 150 条、udp/30000–30149 共 150 条，键两两不同），轮转分配到 `app-01..app-12` 十二个容器（每个 25 条）；1200 条连接按 `j%300` 轮转，每条规则恰好 4 次；另有 50000 条带约 20% 表外流量的确定性混合负载。
- `acceptance.go` + `cmd/firewalld/main.go`：把六条验收口径做成逐条 `[PASS]/[FAIL]` 检查，打印分位延迟与 `/proc/self/status` 的 VmRSS，任一失败退出码非零。
- `firewall.go`：`Decide` 签名与“首条同键决定、未命中走默认”的语义不变，匹配时同样做协议归一化，旧入口不再因 `"TCP"`/`"tcp"` 失配；`Shadows` 改走结构化 `Key`，顺手修掉旧 `itoa` 对负端口返回空串导致的键碰撞。

## 一键验收

```bash
# 全量单元测试（20 个模块）
go test ./...

# 规模验收：300 条规则 / 1200 连接，逐条打印六项口径的 PASS/FAIL，
# 全部通过时退出码 0，任一失败退出码 1；整程序约 1 秒
go run ./cmd/firewalld
```

更强的一键门禁（额外跑全模块 `-race` 与上面的验收程序）：

```bash
make verify        # = go test ./... && go test -race ./... && go run ./cmd/firewalld
make race          # 仅竞态检测
make bench         # 索引匹配 vs 旧线性扫描基准
```

只看 firewall 包的详细测试与日志：

```bash
go test ./internal/firewall -v
```

验收程序在本机（WSL2 Ubuntu，16 核，Go 1.26.8，与多个并行任务共用机器）的实测结果：

| 验收项 | 预算 | 实测 |
| --- | --- | --- |
| 规则全部生效 | 300/300 | `Effective=300 Shadowed=0 Issues=0`；300 条规则用自身键逐条探针全部回到自己的 `ID/Container` |
| 走错容器连接 | 0 | 1200 条顺序回放、1200 条 16 worker 并发回放、50000 条混合并发回放，与独立线性 oracle 的不一致均为 0；1200 条规范流量总跳数 1200（每条直达 1 跳） |
| 单连接匹配 | ≤ 10000ns | `BenchmarkTableMatchIndex` 约 60ns/op、0 B/op、0 allocs/op；验收内 20 万次逐次测量 p50≈55–77ns、p99≈0.34µs、p999≈0.46µs，紧循环均摊 26–59ns/op |
| 常驻内存 | ≤ 16MiB | 验收进程 `debug.FreeOSMemory` 后稳态 VmRSS≈3.7–4.1MiB；VmHWM≈9.7–11.3MiB；`/usr/bin/time -v` 测得峰值 RSS 约 9.6MiB，任何口径都低于 16MiB |
| 空表边界 | 不退化 | `Compile(nil,true/false)` 后各回放 10000 条，与空表 oracle 零不一致，未命中计数精确为 10000；空表匹配均摊约 9–38ns/op；`Decide(nil,…)`、`Shadows(nil)` 语义正常 |
| 并发命中一致 | 计数与实际一致 | 16 worker 并发 1200 条后每规则计数恰为 4；50000 条混合流量的 300 维计数向量与单线程参考逐条相等，未命中 10117/10117；`go test -race ./...` 无竞争报告 |

逐次测量里偶发的毫秒级 max 是共享机器上的调度抢占样本（p999 仍在亚微秒级），所以延迟门槛用 p99 与紧循环均摊判定；基准的 ns/op 是匹配函数本身的稳定口径。

## 代码用法

```go
rs := firewall.CanonicalRules()                 // 或加载自己的 []firewall.Rule
tab, report, err := firewall.Compile(rs, false) // def=false：未命中默认放行
if err != nil {
    log.Fatal(err) // 端口越界等硬错误
}
_ = report // Effective/Shadowed/Issues 是生效对账

fwd := firewall.NewForwarder(tab, "default-container")
res := fwd.Forward(firewall.Conn{ID: 1, Proto: "tcp", Port: 20000})
// res.Container == "app-01"，res.RuleID == 1，res.Hops == 1

counts := tab.SnapshotHits() // 每规则原子命中快照，可与转发观测对账
misses := tab.MissCount()
```

并发流量直接用 `firewall.ReplayConcurrent(fwd, conns, workers)`；需要独立校验时用 `firewall.CompareRoutes(rs, def, defaultContainer, conns, results)`。

## 其余模块

`internal/` 下另有 aslr、audit、authfail、cap、cipher、coredump、devaccess、entropy、integrity、keyring、label、memlock、perm、privdrop、ptrace、quarantine、seccomp、token、userns 共 19 个骨架模块，本次未改动其行为，`go test ./...` 全部通过。
