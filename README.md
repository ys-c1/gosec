# gosec

系统安全与访问控制骨架，20 个模块。

## 令牌吊销与会话登出（internal/token）

旧实现把 `Revoked` 放在令牌值对象里，服务端吊销改不到持票人手中的副本，
导致“吊销后仍能使用、登出后仍能读数据”。修复方式是引入集中式、并发安全的
`Registry`：所有状态集中存放，由 `sync.RWMutex` 裁决，吊销/登出是对共享状态
的一次加锁写入，校验读同一份状态，二者在线性化点上全序排列。

```go
r := token.NewRegistry()
_ = r.Issue("api-token", time.Hour)

r.Check("api-token", 0)  // true
r.Revoke("api-token")    // 立即生效，之后所有 Check 恒为 false
r.Logout("session-id")   // 会话登出语义等同吊销
r.RemainingUses("api-token", 0) // 失效令牌恒为 0
n := r.Purge(0)          // 清理过期/吊销记录，控制常驻内存
```

验收演示：

```
go run ./cmd/tokend
```

验收指标（实测）：

| 项目 | 预算 | 实测 |
| --- | --- | --- |
| 吊销生效 | 立即 | 吊销后 1200 次校验 0 放行 |
| 失效令牌可用次数 | 0 | 0 |
| 单次校验耗时 | < 0.02ms | ~44ns（零分配） |
| 常驻内存（十万令牌） | < 16MB | HeapInuse ~7.4MB / RSS ~12.4MB |
| 并发一致性 | 无撕裂/无倒退 | `-race` 下多轮零违规 |

测试：

```
make test            # 全量
go test -race ./internal/token/   # 竞态检测
go test -bench=. ./internal/token/
```
