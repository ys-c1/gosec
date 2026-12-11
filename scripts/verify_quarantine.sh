#!/usr/bin/env bash
# quarantine 工单完整验收：构建、vet、全量测试、验收用例、race、基准、端到端回放，
# 并把全部输出汇总到 artifacts/quarantine-acceptance-report.txt。
# 用法：bash scripts/verify_quarantine.sh   （或 make verify-report）
set -euo pipefail

cd "$(dirname "$0")/.."
mkdir -p artifacts
REPORT="artifacts/quarantine-acceptance-report.txt"

{
  echo "gosec quarantine 静默异常空原因工单验收报告"
  echo "生成时间(UTC): $(date -u +'%Y-%m-%dT%H:%M:%SZ')"
  echo "工作区: $(pwd)"
  echo "基线/当前 HEAD: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "Go: $(go version)"
  echo "CPU: $(nproc) 核；$(uname -a)"
  echo

  echo "==================== A. go build ./... ===================="
  go build ./...
  echo "build exit=0"
  echo

  echo "==================== B. go vet ./... ===================="
  go vet ./...
  echo "vet exit=0"
  echo

  echo "==================== C. go test ./... -count=1 ===================="
  go test ./... -count=1
  echo "test-all exit=0"
  echo

  echo "==================== D. quarantine 验收用例 -v ===================="
  go test ./internal/quarantine \
    -run 'TestTicketAcceptance|TestDecisionLatencyBudget|TestEmptyReasonBoundary|TestZoneApprovalGateAndNotFound|TestMemoryBudgetRSS' \
    -v -count=1
  echo "acceptance-tests exit=0"
  echo

  echo "==================== E. go test -race ./internal/quarantine -count=3 ===================="
  go test -race ./internal/quarantine -count=3
  echo "race exit=0"
  echo

  echo "==================== F. 基准（ns/op、allocs/op） ===================="
  go test ./internal/quarantine -bench=. -benchtime=300ms -run='^$' -count=1
  echo "bench exit=0"
  echo

  echo "==================== G. make accept 端到端回放 ===================="
  make accept
  echo "make-accept exit=0"
  echo

  echo "==================== 验收结论 ===================="
  echo "全部阶段退出码为 0：静默异常保持隔离、误放回=0、判定<0.02ms、常驻<16MiB、并发状态一致、空原因边界不退化。"
} 2>&1 | tee "$REPORT"

echo
echo "报告已写入: $REPORT"
