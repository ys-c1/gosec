# gosec

系统安全与访问控制骨架，20 个模块。

## 参数级系统调用过滤（internal/seccomp + cmd/seccompd）

事故：过滤只按调用名匹配，带参数的调用一律放行，一个月内放过 1200 次越权挂载。
改为“调用名 + 参数约束”编译成不可变 `Policy`，默认拒绝、首条命中、并发无锁判定，
详见 [docs/seccomp.md](docs/seccomp.md)。

```bash
make verify-seccomp   # 端到端验收，退出码即结论
make test
make race             # seccomp 包 -race
```

| 口径 | 实测 |
|---|---|
| 越权挂载 | 1200 次越权尝试全部拒绝，放行 0 |
| 参数级规则 | 同调用名按 target/fstype/flags 分流，边界含等于 |
| 未命中规则 | 未知名/参数不命中均默认拒绝（EPERM），不退化 |
| 判定耗时 | ~9–14ns/次（预算 20µs，零分配） |
| 常驻内存 | 1 万条规则 Policy ~1.5MB，进程 HeapInuse ~2.5MB（预算 16MB） |
| 并发一致 | 5 万轮热更新撕裂 0 次；8 万次并发 Check 计数无丢失 |
