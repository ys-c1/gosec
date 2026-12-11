.PHONY: test test-race bench verify

test:
	go test ./...

test-race:
	go test -race -count=1 ./...

bench:
	go test -bench='Benchmark' -run='^$' -benchtime=200ms ./internal/privdrop/

# privdrop 降权验收：gofmt/vet/全量测试/-race/基准/量化门禁。
verify:
	bash scripts/verify_privdrop.sh
