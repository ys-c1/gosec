test:
	go test ./...

vet:
	go vet ./...

race:
	go test -race -count=1 ./internal/seccomp/

verify-seccomp:
	go run ./cmd/seccompd

bench-seccomp:
	go test ./internal/seccomp/ -run='^$$' -bench=. -benchmem
