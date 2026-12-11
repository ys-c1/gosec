.PHONY: test race vet accept fmt

test:
	go test ./... -count=1

race:
	go test -race ./internal/entropy/ -count=1 -timeout=120s

vet:
	go vet ./...

# 熵池水位工单（29009）端到端验收回放：32 位低水位启动、300 个并发握手
# 阻塞等待、末步恰好压到 128 阈值后全部成功、判定耗时与 8MiB 内存实测，
# 全部通过时退出码为 0。
accept:
	go run ./cmd/entropyaudit

fmt:
	gofmt -w internal/entropy cmd/entropyaudit
