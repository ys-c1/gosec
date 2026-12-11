# gosec

系统安全与访问控制骨架，20 个模块。

## 测试

```sh
make test          # 等价于 go test ./...
make race          # keyring 模块竞态检测：go test -race ./internal/keyring/
make vet           # go vet ./...
```

## 密钥到期与轮换（internal/keyring）

针对“密钥到期后仍被使用 1200 次、轮换拖到旧密钥用满 2 年、300 份历史数据无法解开”的工单，`internal/keyring` 在保留旧整数谓词 `Expired`/`NeedRotate`/`Pick` 原语义的基础上提供了版本化密钥环 `Manager`：

- 到期即不可用：加密只选当前版本，`now >= ExpiresAt`（含恰好到期）时 `Encrypt` 返回包裹 `ErrKeyExpired` 的错误并计数，绝不回退到过期密钥。
- 轮换按寿命触发：`Policy{Lifetime, RotateAge}` 用整数时长定义阈值，边界口径为含等号的 `age >= RotateAge`；`RotateIfDue` 在边界时刻原子切换新版本且幂等，`DefaultPolicy` 为 2 年寿命、已用 90%（657 天）轮换，留 73 天重叠窗口。
- 解密失败为 0：每把密钥是不可变版本（AES-256-GCM），信封头部 `GKR1 + uint32 版本 + 密钥 ID + nonce` 并作为 GCM AAD；`Decrypt` 只按信封版本取钥，过期、退役版本全部保留，300 份历史档案在轮换和到期后仍逐一可解。
- 并发版本一致：取当前版本指针后释放读锁再密封，一次加密钉住一个版本；信封版本即解密取钥版本。`TestConcurrentEncryptDecryptVersionConsistency` 与工单验收测试在 `-race` 下通过。
- 内存预算：仅用标准库，场景结束后实测 VmRSS 约 5 MiB（上限 16 MiB）。

一键复现工单验收（确定性手工时钟，约 0.1 秒，全过退出码 0）：

```sh
make accept        # 等价于 go run ./cmd/keyaudit
```

验收回放逐项打印 16 条 PASS/FAIL，覆盖 300 份历史解密零失败、1200 次到期使用全拒、657 天边界等值触发且幂等、1200 个并发配对版本一致、VmRSS ≤ 16 MiB。对应测试在 `internal/keyring/acceptance_test.go`（`TestTicketAcceptance`）。
