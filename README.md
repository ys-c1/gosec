# gosec

系统安全与访问控制骨架，20 个模块。

## 进程降权顺序与残留特权（internal/privdrop）

针对“降权时先改用户再改组，改用户后已无权限改组，进程仍留在特权组里，
导致 300 次越权读”的事故，`internal/privdrop` 提供：

- 骨架契约 `Ordered(names)` / `Allowed(uid, rootUID)` / `Step` 原样保留，
  原 `privdrop_test.go` 持续通过；
- `Creds` / `Target`：与 Linux 凭据对应的 UID、主 GID、辅助组集合与能力集，
  组与能力均有确定性指纹，供并发启动比对观测一致性；
- `Kernel`：setgroups/setgid/setuid 的确定性内核规则模型——改组需要
  `CAP_SETGID`（uid 0 等价满足），`setuid` 后 root→非 root 的经典能力集
  被清空，因此“先 setuid 再改组”必然得到 `EPERM`（该规则已在本机用真实
  内核的非特权 `setgroups` 实测对照）；
- `Execute` / `Drop` / `LegacyUserFirstDrop`：唯一执行入口的两种口径——
  修复路径严格按 `setgroups→setgid→setuid` 顺序且失败即返回（绝不吞错）；
  事故路径按 `setuid→setgroups→setgid` 并 `WithContinueOnError` 复现旧
  代码吞错，每一步 EPERM 都留痕；
- `ResidualPrivileges` / `Verify`：以目标身份为基准独立核算残留
  root-uid/root-gid/特权组/能力，并复核目标一致与“无法 setuid(0) 夺回
  root”；正确降权残留恒为 0；
- `DecideRead` / `SimulateReads`：忠实的简化 DAC 读裁决（能力→root→
  属主→属组→other），并把“经残留特权分量放行”计为越权读；
- `RunIncident`：300 个 `root:secret-readers(1001) 0640` 机密文件的
  共享事故口径——旧顺序放行/越权 300、残留 3 项、2 个改组步骤 EPERM；
  修复顺序拒绝 300/300、越权 0、残留 0；
- `SplitExactHalf` / `BuildHalfScenario` / `HalfDrop`：“只降一半”边界——
  2n 个组恰好 n 保留/n 撤销（最小边界 n=1 即 `[2000,1001]` 撤掉机密组、
  保留普通组），奇数或越界撤销集合返回 `ErrNotHalf`；保留半边的属组文件
  仍可读、撤销的机密组文件被拒，证明精确减半、不过度降权；
- `real_linux.go`：真实 syscall 后端 `ApplyReal`（规范顺序、逐步查错、
  回读 `getuid/getgid/getgroups` 并验证无法夺回 root），由
  `cmd/privdropcheck --real-probe` 在独立子进程执行；非 root 环境透明跳过。

验收口径（六条）全部由 `internal/privdrop/acceptance_test.go` 的
`TestAcceptance_*` 编码，并由量化门禁 `cmd/privdropcheck` 实测出证：

```bash
bash scripts/verify_privdrop.sh      # gofmt/vet/全仓库测试/-race/基准/量化门禁
go test -race -count=1 ./internal/privdrop/
go test -bench='Benchmark' -run='^$' -benchtime=200ms ./internal/privdrop/
go run ./cmd/privdropcheck            # 写 reports/privdrop/accept.json 与 summary.json，退出码即结论
```

最近一次实测（Go go1.26.8 linux/amd64，i7-13620H，WSL2 Ubuntu-26.04）：
8/8 门禁通过；规范 Drop 端到端 p95 ≈ 2µs（门槛 1ms，约 500 倍余量）、
热路径 `Verify`/`SimulateReads300` 为 0 堆分配；1 万条启动观测保守常驻
1.83MiB、门禁 GC 活堆 0.35MiB，最小常驻探针 VmHWM ≈ 4.1–4.4MiB
（门槛 8MiB）；32 worker×250=8000 次并发启动指纹唯一、1600 次并发半降
指纹唯一；n=1/n=32 对半边界与 5 万次半降（平均约 1.1µs）均不退化。
详见 `VERIFY_ACCEPTANCE.md` 与 `reports/privdrop/summary.json`。
