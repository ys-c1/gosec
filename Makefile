.PHONY: test race vet accept fmt bench

test:
	go test ./... -count=1

race:
	go test -race ./internal/ptrace/ -count=1

vet:
	go vet ./...

# 调试附加限制工单的端到端验收回放：1200 次跨用户附加零放行、
# 300 份密钥读取一致、判定 <0.02ms、并发一致、同用户跨进程不退化、
# VmRSS <= 8MiB；全部通过时退出码为 0。
accept:
	go run ./cmd/ptraceguard

bench:
	go test -bench=. -benchmem -run='^$$' ./internal/ptrace/

fmt:
	gofmt -w internal/ptrace cmd/ptraceguard
