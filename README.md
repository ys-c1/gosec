# gosec

系统安全与访问控制骨架，20 个模块。

## 测试

```sh
make test          # 等价于 go test ./... -count=1
make race          # quarantine 模块竞态检测：go test -race ./internal/quarantine/
make vet           # go vet ./...
make accept        # quarantine 工单端到端验收回放（见下）
make verify-report # 跑完整验收链并生成 artifacts/quarantine-acceptance-report.txt
```

## 隔离区静默异常空原因（internal/quarantine）

针对“隔离区里 1200 个对象被标为静默异常却没写原因，只有 300 个被正确处理，
其余被直接放回生产”的工单，`internal/quarantine` 在保留既有纯谓词
`ShouldHold(Item)`（`Silent && Reason == ""` → 隔离）与 `Releasable(Item, approved)`
原语义的基础上，提供了并发安全的隔离区台账 `Zone` 与端到端验收回放：

- **规则单一闸门**：`Zone.Release(id, approved)` 每次放行都从不可变 `Item` 重新
  执行 `ShouldHold`；命中“静默且原因为空”一律返回 `ErrHoldBlocked`，
  `approved=true` 也不能覆盖，状态永远停在 `HELD`。
- **误放回为 0**：验收构造 1200 个 `Silent:true, Reason:""` 对象，顺序 +
  16 worker×40 轮并发、共 76.9 万次带批准的对抗放行全部被拒，最终
  `HELD=1200 / RELEASED=0`（该人口内）。
- **300 个正确处理人口不退化**：300 个有明确原因、经批准的对象在同一并发风暴下
  每个恰好成功放行一次（`OutcomeReleased=300`），其余 19.17 万次重复调用得到
  `ErrAlreadyReleased`，证明修复不是“一律扣押”。
- **并发状态一致**：所有状态迁移在同一把互斥锁内完成，`Snapshot()` 在单把读锁内
  拷贝出同一瞬间的一致视图；4 个 observer 并发 `Status/Snapshot` 校验
  “held 永不变、合规状态只沿 PENDING→RELEASED 单调”，`go test -race -count=3`
  通过。演练逻辑在 `campaign.go`，测试与 `cmd/quarantineverify` 共用。
- **判定 ≤ 0.02ms**：热路径就是无分配的布尔谓词；`TestDecisionLatencyBudget`
  以 300 万次判定的聚合平均（benchmark ns/op 同口径）断言 `AvgNS ≤ 20000`，
  实测为纳秒量级；`BenchmarkShouldHoldMix` 等基准显示 0 allocs/op。
- **常驻内存 ≤ 16MB**：仅用标准库，1500 对象台账 + 并发演练后两轮 GC，
  从 `/proc/self/status` 读 `VmRSS` 断言 ≤ 16 MiB（实测约 5 MiB）；
  `-race` 构建下跳过该 RSS 硬门槛（race 运行时自身占数百 MiB），
  并发正确性由 race 测试独立保证。
- **空原因边界不退化**：`TestEmptyReasonBoundary` 锁定
  `Reason == ""` 的严格等值语义，覆盖静默空原因、静默有原因、非静默空原因、
  纯空白原因等边界组合。

一键复现工单验收（确定性、无外部依赖，约 1 秒，全过退出码 0）：

```sh
make accept
```

验收用例在 `internal/quarantine/acceptance_test.go`（`TestTicketAcceptance`、
`TestDecisionLatencyBudget`、`TestEmptyReasonBoundary`、
`TestMemoryBudgetRSS`）；完整证据链与实测数字见
`artifacts/quarantine-acceptance-report.txt`（由
`scripts/verify_quarantine.sh` 生成），复现说明见 `VERIFY_ACCEPTANCE.md`。
