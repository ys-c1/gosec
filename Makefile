.PHONY: test vet build verify-aslr campaign

test:
	go test ./...

vet:
	go vet ./...

build:
	go build ./...

verify-aslr:
	bash scripts/verify_aslr.sh

campaign:
	go build -ldflags='-s -w' -o bin/gosec-layout ./cmd/layout
	go run ./cmd/layoutcampaign -bin bin/gosec-layout
