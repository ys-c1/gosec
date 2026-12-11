# gosec

系统安全与访问控制骨架，20 个模块。

## 测试

```sh
make test          # 等价于 go test ./...
make race          # cipher 模块竞态检测：go test -race ./internal/cipher/
make vet           # go vet ./...
```

## 握手参数协商（internal/cipher）

旧实现按客户端给出的顺序逐组试握手，两端都支持全部 40 种组合时要试满 40 组，
单次握手从 5ms 涨到 120ms，高峰 300 个连接超时。根因是**把协商做成了“试”——
每种组合都要真跑一遍握手才能确认可用**。

修复方式是把每端的参数集合压成 40 位位图（`Offer`），协商退化为一次与运算加
一次 bit 扫描，结果与组合数量无关：

```go
o := cipher.AllSuites()                 // 或 cipher.OfferOf(ids...) / OfferFromNames(...)
s, ok := cipher.Negotiate(client, server) // O(1)，无分配，与调用方向无关
```

- 参数空间：密钥交换 5 种（x25519、x25519+p256 混合、p256、p384、p521）×
  AEAD 2 种（aes-256-gcm、aes-128-gcm）× KDF 哈希 4 种
  （sha256、sha384、sha512/256、sha512）= **40 种**，`cipher.Suites()` 给出规范优先级表。
- 选中规则：双方共同支持且规范优先级最高的一项；全集对全集、单元素对自身
  这类“两端完全相同”的边界走同一条常数路径，不退化。
- 结果只由两个集合决定：与客户端列举顺序、重复项、调用方向、并发都无关。

握手本身（`NewClient`/`NewServer`/`Run`）只对**协商选中的组**生成临时密钥并做
ECDH，不再逐组试。转录摘要与确认标签用协商出的哈希做 HMAC，两端结果必须一致
（`Result.KeyCheck`）。支持分阶段推进 `Hello → Handle → Finish → Confirm`，
也可用 `Run` 一次驱动内存内握手。

验收演示：

```sh
make accept        # 等价于 go run ./cmd/hsdemo
```

验收指标（本机实测）：

| 项目 | 预算 | 实测 |
| --- | --- | --- |
| 协商耗时（全集对全集） | ≤ 0.05ms | ~1ns（含报文解析 ~0.2µs） |
| 单次握手（40 种组合逐一） | ≤ 10ms | 中位 ~2–3.5ms，P-521 最慢 |
| 300 并发连接超时 | 0 | 0（总耗时 ~33ms） |
| 常驻内存 | ≤ 16MB | 5000 次握手后 RSS ~9MB |
| 相同组合集合边界 | 不退化 | 全集/单元素均选中自身 |
| 并发协商一致性 | 无分歧 | 300 路 0 分歧 |

对应测试：`internal/cipher/suite_test.go`（正确性、穷举对拍、并发一致性）、
`internal/cipher/acceptance_test.go`（四项硬预算，`-race` 下豁免耗时与 RSS 断言）。
