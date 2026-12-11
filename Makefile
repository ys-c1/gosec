test:
	go test ./...

# -race 需要 cgo，而 cgo 二进制里 AllThreadsSyscall 返回 ENOTSUP：竞态检测
# 能覆盖锁与计数，但无法验证“capset 作用到所有线程”，后者以 CGO_ENABLED=0
# 的 scripts/acceptance.sh 为准。
race:
	go test -race ./...

acceptance:
	bash scripts/acceptance.sh

capverify:
	CGO_ENABLED=0 go run ./cmd/capverify --out artifacts/cap-report.json
