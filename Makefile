test:
	go test ./...

race:
	go test -race ./internal/perm/

bench:
	go test -run='^$$' -bench=. -benchmem ./internal/perm/

audit:
	go run ./cmd/sec umask-audit

.PHONY: test race bench audit
