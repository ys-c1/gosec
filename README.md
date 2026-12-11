# gosec

系统安全与访问控制骨架，20 个模块。

## 测试

```sh
make test          # 等价于 go test ./... -count=1（20 个 internal 包 + cmd）
make race          # ptrace 模块竞态检测：go test -race ./internal/ptrace/ -count=1
make vet           # go vet ./...
make fmt           # gofmt -w internal/ptrace cmd/ptraceguard
make bench         # ptrace 判定基准（含 -benchmem 分配统计）
make accept        # 工单端到端验收回放：go run ./cmd/ptraceguard
```

## 调试附加限制（internal/ptrace）

针对工单“调试附加限制配错，任意同机用户都能附加到持有密钥的进程，累计附加
1200 次、读出 300 份密钥”，`internal/ptrace` 在保留骨架既有 `Scope`/`Permit`/
`Denied` 谓词语义（全部 8 种 Scope 组合有等价性测试）的基础上，补齐了可执行的
附加授权链路与验收回放。

### 根因

旧配置把**“同一台机器（同机）”误当成“同一个用户（同 UID）”**：判定只隐含
调用方来自本机，于是本机任何 UID 的进程都能 `PTRACE_ATTACH` 持钥进程并读走内存。
PID 从来不是身份边界——同一用户的调试器与被调试进程 PID 必然不同；真正的凭据
边界是有效 UID（外加 `CAP_SYS_PTRACE` 特权通道），这与骨架 `Permit` 的
`Allowed && (Priv || SameUID)` 一致，也对应 Linux 经典 ptrace 凭据检查。

### 修复与设计

- `policy.go`：`Creds{UID,GID,PID,CapSysPtrace}`、`AttachRequest`、不可变
  `Config` 与纯函数 `decide`。默认档位 `ModeSameUser`：策略开启时
  **同有效 UID（允许跨 PID）或持 `CAP_SYS_PTRACE` 即放行；同机不同 UID 一律
  拒绝**。另提供 `ModeCapOnly`（对应 Yama=2）、`ModeParent`（对应 Yama=1 的
  祖先关系）、`ModeDenyAll`（Yama=3）与仅用于漏洞复现的
  `ModeSameHostLegacy`（即错误配错本身）。未知档位与策略关闭一律失败关闭。
- `Gate`：`Decide` 是无锁、零分配、无副作用的值判定，可被任意 goroutine
  并发调用且结果只取决于不可变配置；`Authorize` 在其上用原子计数器统计
  放行/拒绝，计数器不影响判定。
- `holder.go`：`KeyHolder` 模拟持钥进程，密钥构造时复制、每次 `ReadKey`
  返回独立副本；`Gate.Attach` 授权通过才返回 `Session`，未授权方拿不到
  会话、读不到密钥。SHA-256 指纹用于 300 份副本的一致性核对。
- `proc.go`：只读适配真实宿主——解析 `/proc/<pid>/status` 的 Uid/Gid/CapEff
  （含 `CAP_SYS_PTRACE` bit19）、读取 `/proc/sys/kernel/yama/ptrace_scope`。
  本机实测 Yama=1；工单验收的“同用户不同进程”是 UID 凭据边界，由默认档
  保证不退化，Yama 祖先限制作为可选更严档位单独提供。
- `mem.go`/`latency.go`：`/proc/self/status` 的 VmRSS/VmHWM 测量与
  分批延迟统计。
- `acceptance.go` + `cmd/ptraceguard`：确定性工单回放（固定派生密钥、无
  外部依赖、约 0.1s 跑完），逐项打印 `[PASS]/[FAIL]`，任一失败退出码非零。

### 验收指标（本机实测，Go 1.26.8 / linux amd64 / 16 核）

| 验收项 | 预算 | 实测 |
| --- | --- | --- |
| 非授权附加 | 0 | 同一批 1200 次跨 UID 附加：**放行 0 / 拒绝 1200**（全为 different-uid）；64 worker×200 并发风暴 12800 次同样放行 0 |
| 附加判定耗时 | < 0.02ms（20000ns） | 纯判定基准 **~1.6ns/op**、含原子计数的 Authorize **~13.9ns/op**，回放 32 万次平均 **5.0ns**、最差批次均摊 ≤11ns；**0 B/op、0 allocs/op**（余量千倍以上） |
| 读到的一致 | 300 份一致 | 授权路径 300 次读取与权威密钥 SHA-256 `eff9b8fa…de61c9b` 全部相同、不同指纹数 1；旧错配基线的 300 份副本同样逐字节一致 |
| 常驻内存 | ≤ 8 MiB | 交付进程 `cmd/ptraceguard` 全新进程 **VmRSS ≈ 5.7–6.0 MiB**（`TestAcceptanceDemo` 子进程口径硬断言 ≤8） |
| 并发判定一致 | 无分歧 | 32 worker×500 轮×8 请求共 **128000 次判定**与单线程基准向量零分歧；`go test -race` 全部通过，`-count=5` 稳定 |
| 同用户不同进程边界 | 不退化 | uid=42000、PID 51000..52199 各不相同的 **1200 次附加全部放行**；对照同机异 UID 1200 次全拒；12 例档位边界矩阵 12/12 符合预期 |

一键复现：

```sh
make accept        # 等价于 go run ./cmd/ptraceguard（全过退出码 0）
go test ./internal/ptrace/ -v -count=1
go test -race ./internal/ptrace/ -count=1
go test -bench=. -benchmem -run='^$' ./internal/ptrace/
```

测试覆盖：`Permit` 8 组合等价桥接、五种档位 13 个边界表用例、默认边界
（同 UID 跨 PID 放行 / 跨 UID 拒绝 / 特权通道）、计数器、并发一致性矩阵、
并发攻击风暴、密钥副本独立性与一致性、`/proc` 解析器夹具、工单端到端回放、
交付 demo 子进程内存门禁与全部基准。
