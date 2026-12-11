.PHONY: test race vet accept fmt

test:
	go test ./...

race:
	go test -race ./internal/keyring/ -count=1

vet:
	go vet ./...

# 密钥到期/轮换工单的端到端验收回放：300 份历史解密、1200 次到期拒绝、
# 寿命边界、并发版本一致性与 16MiB 常驻内存，全部通过时退出码为 0。
accept:
	go run ./cmd/keyaudit

fmt:
	gofmt -w internal/keyring cmd/keyaudit
