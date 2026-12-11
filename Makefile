.PHONY: test race vet accept fmt

test:
	go test ./...

race:
	go test -race -count=1 ./internal/cipher/

vet:
	go vet ./...

# 握手协商性能工单的端到端验收回放：协商 0.05ms、握手 10ms、
# 300 并发零超时、常驻内存 16MB、相同集合边界、并发一致性，
# 全部通过时退出码为 0。
accept:
	go run ./cmd/hsdemo

fmt:
	gofmt -w internal/cipher cmd/hsdemo
