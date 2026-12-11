#!/usr/bin/env bash
# verify_privdrop.sh —— internal/privdrop 降权顺序与残留特权验收的一键量化门禁。
#
# 覆盖题面六项验收口径 + 300 次越权读事故复现：
#   1. 降权顺序正确（setgroups→setgid→setuid，改组先于改用户）
#   2. 残留特权为 0（独立复核 + 无法夺回 root）
#   3. 降权耗时 <= 1ms（批量分位 p95）
#   4. 常驻内存 <= 8MB（组件观测集 + 最小常驻探针 VmHWM 双口径）
#   5. 并发启动观测到的降权结果一致（8000 次指纹唯一，-race）
#   6. “只降一半”边界不退化（2 组最小对半 / 64 组 32/32 / 奇数拒绝）
#
# 用法：bash scripts/verify_privdrop.sh
# 退出码 0 表示全部门禁通过；日志与 JSON 产物在 reports/privdrop/。
set -euo pipefail

# 切换到仓库根目录（脚本位于 scripts/ 下）。
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT}"

# 兼容 Go 的常见安装位置（平台验收脚本会显式 export，这里兜底）。
for d in /usr/local/go/bin /usr/lib/go-1.26/bin /usr/lib/go/bin /usr/lib/go-1.25/bin; do
  if [ -d "${d}" ]; then export PATH="${d}:${PATH}"; fi
done

REPORT_DIR="reports/privdrop"
mkdir -p "${REPORT_DIR}"
LOG="${REPORT_DIR}/verify.log"
: > "${LOG}"

say() { printf '\n==== %s ====\n' "$*" | tee -a "${LOG}"; }
run() { echo "+ $*" | tee -a "${LOG}"; "$@" 2>&1 | tee -a "${LOG}"; }

say "[1/8] 环境与工具链"
go version | tee -a "${LOG}"
uname -a | tee -a "${LOG}"

say "[2/8] gofmt 格式检查（无输出即合格）"
UNFORMATTED="$(gofmt -l internal/privdrop cmd/privdropcheck)"
if [ -n "${UNFORMATTED}" ]; then
  echo "以下文件未格式化:" | tee -a "${LOG}"
  echo "${UNFORMATTED}" | tee -a "${LOG}"
  gofmt -d ${UNFORMATTED} | tee -a "${LOG}"
  exit 1
fi
echo "gofmt 全部合格" | tee -a "${LOG}"

say "[3/8] go vet 全仓库静态检查"
run go vet ./...

say "[4/8] 全仓库编译"
run go build ./...

say "[5/8] 全仓库单元测试（-count=1，20 个模块回归）"
run go test -count=1 ./... 2>&1 | tee "${REPORT_DIR}/go-test-all.log"

say "[6/8] privdrop 包竞态检测（-race -count=1，并发一致性口径）"
run go test -race -count=1 ./internal/privdrop/ 2>&1 | tee "${REPORT_DIR}/go-test-privdrop-race.log"

say "[7/8] 基准（降权/复核/300 读/半降热路径）"
run go test -bench='Benchmark' -run='^$' -benchtime=200ms ./internal/privdrop/ 2>&1 | tee "${REPORT_DIR}/go-bench.log"

say "[8/8] 量化门禁 cmd/privdropcheck（写 accept.json/summary.json）"
run go run ./cmd/privdropcheck 2>&1 | tee "${REPORT_DIR}/privdropcheck.log"

say "门禁 JSON 结论"
grep -m1 '"overall_pass"' "${REPORT_DIR}/summary.json" | tee -a "${LOG}"
PASS_COUNT="$(grep -c '"pass": true' "${REPORT_DIR}/summary.json" || true)"
echo "summary.json 中 pass=true 的门禁数: ${PASS_COUNT}" | tee -a "${LOG}"

if ! grep -q '"overall_pass": true' "${REPORT_DIR}/summary.json"; then
  echo "量化门禁未全部通过，见 ${REPORT_DIR}/accept.json" | tee -a "${LOG}"
  exit 1
fi

say "全部验收步骤完成：PASS"
echo "产物目录: ${ROOT}/${REPORT_DIR}" | tee -a "${LOG}"
