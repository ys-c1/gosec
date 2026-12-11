# gosec

系统安全与访问控制骨架，20 个模块。

## 审计子系统（`internal/audit`）

只追加（append-only）的审计流水，针对“写入接口返回成功、记录却缺失”的问题，
确立一条硬契约：**`Append` 返回 nil 当且仅当记录已 fsync 落盘**；任何失败都上抛错误，
序号不推进、索引不变更，绝不假成功。

### 可靠性设计

- **帧格式**：定长头 + 长度前缀 + 变长字段 + CRC32-IEEE。每条记录自描述、自校验。
- **撕裂尾恢复**：ENOSPC/崩溃留下的半截帧在打开时自动截断到上一条完整帧边界（`ErrTorn`）；
  文件中间出现完整帧 CRC 失败则 fail-closed 返回 `ErrCorrupt`，拒绝静默跳过——
  静默跳过正是断号隐身的根源。
- **连续序号**：单互斥串行化序号分配与写入，失败不占号。并发下序号严格连续、无重号无缺号。
- **提权-上下文绑定**：提权写入时强制对上下文载荷算 SHA-256 存证；
  溯源（`TraceID`/`Verify`）重算比对，上下文内容被改即返回 `ErrContextMismatch`。
- **磁盘满**：ENOSPC/EDQUOT 归一化为 `ErrNoSpace`；脏偏移在下次写入前截断，
  恢复后序号不跳号、内容不串台。
- **常驻内存**：内存只保留 `id → (seq, offset)` 定位索引，不缓存载荷，带硬性上限
  （`WithIndexCap`，默认 20 万条）。

### 主要 API

| API | 作用 |
| --- | --- |
| `Open(dir, ...Option)` | 打开/恢复流水，重建内存索引 |
| `(*Store).Append / AppendAt` | 同步写入一条记录（含 fsync），返回落盘序号 |
| `(*Store).TraceID(id)` | 提权溯源：返回提权记录与绑定上下文并校验摘要 |
| `(*Store).Missing()` | 返回全部断号区间，空切片即零缺失 |
| `(*Store).Verify()` | 全量验收：零断号、提权全可溯源且内容对得上、索引与流水一致 |
| `(*Store).Scan(fn)` | 按序号顺序遍历 |
| `(*Store).Stats()` | 记录数、最大序号、WAL 字节数、索引条目数 |

### 验收基准（本机实测）

| 指标 | 要求 | 实测 |
| --- | --- | --- |
| 缺失段 | 0 | 0（含 20 轮随机 ENOSPC 注入压测后） |
| 300 次提权溯源 | 全部可追、内容对得上 | 0 失败，篡改可被 `ErrContextMismatch` 检出 |
| 单条写入延迟 | < 0.5ms | 均值约 1.3–1.5µs（含真实 fsync），p99 ≈ 2µs |
| 常驻内存（10 万索引） | < 32MiB | HeapAlloc ≈ 7MiB |
| 并发序号 | 连续 | 32 goroutine × 2000 条，序号恰为 1..64000，`-race` 通过 |
| 磁盘满 | 不退化 | 返回 `ErrNoSpace`，恢复后零断号、可完整重放 |

### 运行

```bash
make test                       # 全量测试
go test ./internal/audit/ -race # 竞态检测
go test ./internal/audit/ -bench=BenchmarkAppend -benchtime=50000x
go run ./cmd/auditdemo          # 端到端演示：缺失段/提权溯源/重启重放
```
