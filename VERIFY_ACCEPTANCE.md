# quarantine 工单验收复现说明

题面：隔离区 1200 个对象标了静默异常却没写原因，只有 300 个被正确处理，
其余被直接放回生产。验收口径：

| 验收项 | 机械判据 | 对应实现/测试 |
|---|---|---|
| 静默异常保持隔离 | 1200 个 `Silent=true, Reason=""` 最终状态全部 `HELD` | `TestTicketAcceptance [1/5][2/5][4/5]` |
| 误放回为 0 | 顺序 1200 次 + 并发 768000 次 `Release(id,true)` 全部 `HOLD_BLOCKED`，`falseRelease=0` | `zone.go` 闸门、`campaign.go`、`cmd/quarantineverify` 阶段 3/4 |
| 判定 ≤ 0.02ms | 300 万次判定聚合平均 `AvgNS ≤ 20000`（20000ns = 0.02ms） | `latency.go`、`TestDecisionLatencyBudget` |
| 常驻内存 ≤ 16MB | 场景后 `VmRSS ≤ 16 MiB`（Linux `/proc/self/status`） | `mem.go`、`TestMemoryBudgetRSS` |
| 并发放行状态一致 | 16 worker×40 轮 + 4 observer，违反数=0；300 个合规 ID 恰好放行一次 | `campaign.go`、`TestTicketAcceptance [3/5]`，`go test -race` |
| 空原因边界不退化 | 表驱动边界用例全部符合 `Silent && Reason==""` 严格语义 | `TestEmptyReasonBoundary` |

## 一键验收（推荐）

```sh
cd /home/ys/feedback/uidreczz28kBqGTmfaa
make accept
```

预期输出末尾：

```text
[PASS] 验收结论：全部通过（ACCEPTANCE PASS），PASS=… FAIL=0
```

退出码为 0。该命令等价于 `go run ./cmd/quarantineverify`，约 1 秒完成，
不依赖网络、数据库或常驻服务。

## 完整证据链

```sh
bash scripts/verify_quarantine.sh   # 或 make verify-report
```

依次执行 `go build ./...`、`go vet ./...`、`go test ./...`、
quarantine 验收用例 `-v`、`go test -race -count=3`、基准测试与 `make accept`，
全部输出汇总到 `artifacts/quarantine-acceptance-report.txt`。

单独运行：

```sh
go test ./internal/quarantine -v -count=1
go test -race ./internal/quarantine -count=3
go test ./internal/quarantine -bench=. -benchtime=300ms -run='^$'
```

说明：

- `-race` 构建下 `TestMemoryBudgetRSS` 不做 16MiB RSS 硬断言（竞态运行时
  自身常驻数百 MiB），并发正确性由 race 测试保证；标准验收走普通 `go test`
  与 `make accept`。
- 所有代码仅使用 Go 标准库，`go.mod` 无外部依赖。
