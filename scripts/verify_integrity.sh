#!/usr/bin/env bash
# 验收闸门：格式化、静态检查、功能测试、并发一致性、12 万文件性能与内存。
#
# 用法：bash scripts/verify_integrity.sh
# 退出码 0 表示全部通过；任一步失败立即退出。
set -euo pipefail

cd "$(dirname "$0")/.."

step() { printf '\n==> %s\n' "$*"; }

step "gofmt（仅检查本次新增/改动文件）"
out=$(gofmt -l internal/integrity/measure.go internal/integrity/measure_test.go \
  internal/integrity/mkfifo_linux_test.go internal/integrity/mkfifo_other_test.go cmd)
if [[ -n "$out" ]]; then
  echo "以下文件未格式化："; echo "$out"; exit 1
fi

step "go vet"
go vet ./...

step "构建"
go build ./...

step "功能测试（含 12 万文件 10 秒与 32MB 验收）"
go test -count=1 -v ./internal/integrity/

step "并发一致性（-race，重复 5 轮）"
go test -race -count=5 -run 'TestMeasureDeterministicAcrossConcurrency|TestMeasureSingleFileBoundary' ./internal/integrity/

step "全量测试"
go test -count=1 ./...

step "基准"
go test -run '^$' -bench 'BenchmarkMeasureSmallTree|BenchmarkDigestFile' -benchmem ./internal/integrity/

echo
echo "全部闸门通过。"
