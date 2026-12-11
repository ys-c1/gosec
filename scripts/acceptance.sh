#!/usr/bin/env bash
# 能力白名单收敛的一键验收：
#   1) go vet；2) 全量构建；3) 全量单测（含 userns 隔离用例）；
#   4) 构建精简验收驱动并以 CGO_ENABLED=0 运行七项指标，落盘 JSON 证据；
#   5) 打印证据关键字段。任一环节失败立即非零退出。
#
# 验收驱动必须在 CGO_ENABLED=0 下运行：capset 要通过 AllThreadsSyscall
# 作用到所有 OS 线程，cgo 链接的二进制里该调用固定返回 ENOTSUP，收敛
# 只剩当前线程有效。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/go/bin"

mkdir -p artifacts/verify

echo "== [1/5] go vet =="
go vet ./...

echo "== [2/5] go build ./... =="
CGO_ENABLED=0 go build ./...

echo "== [3/5] go test ./... -count=1 =="
go test ./... -count=1

echo "== [4/5] 构建并运行验收驱动（真实 userns 启动 + 300 条路由事故复现）=="
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o artifacts/verify/capverify ./cmd/capverify
./artifacts/verify/capverify \
	--whitelist net_bind_service,net_raw \
	--workers 8 \
	--iterations 20000 \
	--check-samples 200000 \
	--boot-procs 8 \
	--boot-iters 200 \
	--out artifacts/cap-report.json \
	2>&1 | tee artifacts/verify/capverify.log

echo "== [5/5] 验收证据关键字段 =="
grep -E '"pass"|"id"|"excess"|"boundingExcess"|"meanNs"|"p99Ns"|"maxNs"|"vmHWMKiB"|"distinct"|"consistent"|"routesWrittenBefore"|"routesWrittenAfter"|"routesDeniedAfter"|"notNoOp"' \
	artifacts/cap-report.json | head -80 || true

echo
echo "验收证据：artifacts/cap-report.json、artifacts/verify/capverify.log"
