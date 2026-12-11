# gosec

系统安全与访问控制骨架，20 个模块。

## 启动后只保留白名单能力（internal/capconf、internal/service）

题面：进程启动后仍保留 18 项特权能力（含 `net_admin` 改网络配置、`sys_time`
改系统时间），被利用后改写宿主机路由 300 次。修复后进程启动即把能力收敛到
白名单，任何时刻持有白名单之外的能力都视为不可信。

### 收敛路径

`capconf.Apply` 是唯一入口，顺序固定：

1. **先丢边界集**（`PR_CAPBSET_DROP`）：此时仍持有 `CAP_SETPCAP`；若反过来先清
   permitted/effective，边界集会静默保留（`EPERM`），仍可用 `setcap` 重新提权。
2. **再清实际能力**：`effective/permitted/inheritable` 只留白名单。capability 是
   per-thread 属性，用 `AllThreadsSyscall` 一次性写到所有 OS 线程，避免运行
   时把 goroutine 调度到仍保留旧位图的线程上。
3. **收环境集**：先 `PR_CAP_AMBIENT_CLEAR_ALL`，再仅对「白名单 ∩ permitted ∩
   inheritable」逐位抬起。
4. **设 `no_new_privs`**：此后 exec 也不能借 setuid/setcap 文件把特权带回来。
5. **回读校验**：用 `capget(2)` 原始位图（不解析 `/proc`）算出残余越界。

`service.Boot` 在业务 goroutine 启动前调用 `Apply`；`service.Handle` 每个请求前做
一次 `capconf.Check`，发现越界就拒绝服务，绝不「带病继续跑」。

### 热路径与边界

- `Check` 只有一次 `capget(2)` + 一次掩码比较，零分配；实测 p50≈150ns、
  p99≈200ns，满足 0.01ms（10µs）口径。边界集逐位读取要 41 次 `prctl`，不进
  热路径；由 `CheckStrict`/`Audit` 在启动期与低频巡检时做。
- 常驻内存只有白名单位图 + 固定大小环形违规日志（默认 16 条），不随校验
  次数增长；服务进程 VmHWM 约 3.7MiB，满足 8MiB 口径。
- 白名单为空是合法输入，语义是「不保留任何能力」而不是「跳过检查」：
  收敛到 0 项、边界集为空、`Check(0)` 仍会报出任何越界能力。

### 验收

```bash
make acceptance        # 等价于 bash scripts/acceptance.sh
# 或单独运行驱动：
CGO_ENABLED=0 go run ./cmd/capverify --out artifacts/cap-report.json
```

> 必须 `CGO_ENABLED=0`：cgo 链接的二进制里 `AllThreadsSyscall` 固定返回
> `ENOTSUP`，capset 只能落到当前线程，收敛名不副实。脚本已显式设置。

驱动在真实进程启动路径上验证七项：

1. 启动后 eff/prm/inh/amb/bnd 均 ⊆ 白名单；
2. 白名单之外的能力数为 0（含边界集）；
3. 能力检查 p99 ≤ 10µs；
4. 服务进程 VmHWM ≤ 8MiB；
5. 同时启动 8 个各自独立 user+net namespace 的进程，8/8 观测到同一能力集、
   请求拒绝 0；
6. 空白名单边界收敛到零能力且 `Check(0)` 仍报违规；
7. 事故复现（附加证据）：隔离 netns 内收敛前写路由 300/300 成功，收敛后
   0/300 成功、300 次被内核以 `EPERM` 拒绝。

证据落盘到 `artifacts/cap-report.json`。每个验收子进程都在 `CLONE_NEWUSER |
CLONE_NEWNET` 里运行，既拿到了等价于「启动时带 41 项特权」的初始状态，也
保证事故复现碰不到宿主机路由。

### 示例进程

```bash
CGO_ENABLED=0 go build -o sec ./cmd/sec
unshare -Ur ./sec run -whitelist net_bind_service,net_raw -requests 5
# startup retained=41 … after eff=net_bind_service,net_raw bnd=net_bind_service,net_raw no_new_privs=true
```
