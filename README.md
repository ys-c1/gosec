# gosec

系统安全与访问控制骨架，20 个模块。

## ASLR 重启布局随机化验收（internal/aslr + cmd/layout）

针对“同一进程重启 1200 次布局完全相同、命中同一组物理页与缓存集合，
启动耗时 20ms→200ms”的问题，`internal/aslr` 实现了每进程种子驱动的
内存布局规划器（CSPRNG 种子 + splitmix64 + 28 位 ASLR 滑动 + 每区域独立
槽内抖动 + 页级缓存色坐标 + SHA-256 布局指纹/纯几何 PlanKey），
`cmd/layout` 是被重启的精简进程，`cmd/layoutcampaign` 驱动真实子进程战役。

六条验收口径（布局次次不同 / 启动 ≤20ms / 1200 次分布均匀 / 常驻 ≤8MB /
固定种子边界不退化 / 并发互异且读回一致）均固化在
`internal/aslr/aslr_accept_test.go`，并由闸门脚本端到端复现：

```bash
make test            # 全量 go test（aslr 包内含真实 1200 次子进程战役）
make verify-aslr     # gofmt/vet/详细测试/-race×2/构建/1200+1200+64 真实战役/全量测试
```

战役实测证据见 `artifacts/aslr-acceptance.md`、`artifacts/aslr-campaign.md`
与 `artifacts/aslr-campaign.json`（含三份 `aslr-observations-*.jsonl` 原始观测）。

手动单次观测：

```bash
go build -ldflags='-s -w' -o bin/gosec-layout ./cmd/layout
./bin/gosec-layout                      # 随机布局 JSON
./bin/gosec-layout -seed 0x5EED12345678ABCD   # 固定种子边界（逐字节同布局）
GOSEC_LAYOUT_SEED=42 ./bin/gosec-layout        # 环境变量固定种子
```
