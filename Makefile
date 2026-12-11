.PHONY: test race vet fmt accept verify-report

test:
	go test ./... -count=1

race:
	go test -race ./internal/quarantine/ -count=1

vet:
	go vet ./...

fmt:
	gofmt -w internal/quarantine cmd/quarantineverify

# 静默异常空原因工单的端到端验收回放：
# 1200 个静默无原因对象全部保持隔离、误放回为 0、300 个合规对象恰好放行一次、
# 并发观测状态一致、判定平均 < 0.02ms、VmRSS < 16MiB。全过退出码为 0。
accept:
	go run ./cmd/quarantineverify

# 生成 artifacts/quarantine-acceptance-report.txt 完整证据报告。
verify-report:
	bash scripts/verify_quarantine.sh
