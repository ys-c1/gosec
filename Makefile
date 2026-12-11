.PHONY: test race bench acceptance verify

test:
	go test ./...

race:
	go test -race ./...

bench:
	go test ./internal/firewall -bench=. -benchmem -run=^$$ -benchtime=300ms

acceptance:
	go run ./cmd/firewalld

# 一键验收：全量测试 + 全模块竞态检测 + 300/1200 规模验收程序
verify: test race acceptance
