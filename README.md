# gosec

系统安全与访问控制骨架，20 个模块。

## 用户命名空间映射（internal/userns）

针对“用户命名空间映射重叠、容器内 uid 0 映射到宿主 uid 0，容器内 300 次操作直接改到宿主文件”的事故，`internal/userns` 提供：

- `Map`：与 `/proc/<pid>/uid_map` 一行同构的连续 UID 映射 `{Inside, Outside, Length}`；
- `Valid`：结构校验（正长度、非负起点、溢出与 uid_t 上界，溢出安全的半开区间）；
- `Validate` / `Compile`：映射表完整安全不变量——每段合法、禁止 `{0,0,L}` root 恒等重合、内侧与宿主侧两个方向均不得重叠；`Compile` 产出并发只读安全的不可变 `Table`，支持 UID 翻译；
- `RootMap`：确定性标准规划 `{0, 100000, length}`，相同请求并发得到完全一致的映射，`length=1` 边界同样成立；
- `Allocator`：并发安全的宿主 UID 池 bump 分配器，互斥游标保证并发启动领取的宿主段构造上两两不重叠，`Snapshot` 给出无撕裂的一致观测；
- `SimulateRootWrites`：300 次操作 / 300 个宿主文件的事故后果共享模型（测试与量化门禁同一口径）；
- `ParseUIDMap` / `FormatUIDMap`：与真实 `uid_map` 文本互通。

验收口径（六条）全部由 `internal/userns/acceptance_test.go` 的 `TestAcceptance_*` 编码，并由量化门禁 `cmd/usernscheck` 实测出证：

```bash
bash scripts/verify_userns.sh     # gofmt/vet/全仓库测试/-race/基准/量化门禁，约 1 分钟
go test -race -count=1 ./internal/userns/
go test -bench='Benchmark' -run='^$' -benchtime=200ms ./internal/userns/
go run ./cmd/usernscheck          # 写 reports/userns/accept.json 与 summary.json，退出码即结论
```

最近一次实测（Go go1.26.8 linux/amd64，i7-13620H，WSL2 Ubuntu-26.04）：7/7 门禁通过；映射检查 p95 ≈ 16ns（门槛 20µs，约 1200 倍余量）、零分配；2 万段分配器保守常驻 0.56MiB，1 万容器最小常驻探针 VmHWM ≈ 4.5MiB（门槛 8MiB）；32 worker×250=8000 次并发分配构成连续槽位排列、128 万次并发只读不一致 0；5 万次 length=1 分配平均约 60ns。详见 `VERIFY_ACCEPTANCE.md` 与 `reports/userns/summary.json`。
