#!/usr/bin/env bash
# verify_userns.sh —— internal/userns 用户命名空间映射验收的一键量化门禁。
#
# 覆盖题面六项验收口径 + 300 次操作事故复现：
#   1. 映射不重叠（内侧/宿主侧双方向）
#   2. 容器内 root 与宿主 root 不重合
#   3. 映射检查 <= 0.02ms（20µs，分位统计）
#   4. 常驻内存 <= 8MB（包结构保守字节 + 门禁进程 VmHWM）
#   5. 并发启动观测到的映射一致（-race + 8000 次并发分配集合不变量）
#   6. 映射长度为 1 边界不退化（正确性 + 5 万次分配/检查耗时）
#
# 用法：bash scripts/verify_userns.sh
# 退出码 0 表示全部门禁通过；日志与 JSON 产物在 reports/userns/。
set -euo pipefail

# 切换到仓库根目录（脚本位于 scripts/ 下）。
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT}"

# 兼容 Go 的常见安装位置（平台验收脚本会显式 export，这里兜底）。
for d in /usr/local/go/bin /usr/lib/go-1.26/bin /usr/lib/go/bin /usr/lib/go-1.25/bin; do
  if [ -d "${d}" ]; then export PATH="${d}:${PATH}"; fi
done

REPORT_DIR="reports/userns"
mkdir -p "${REPORT_DIR}"
LOG="${REPORT_DIR}/verify.log"
: > "${LOG}"

say() { printf '\n==== %s ====\n' "$*" | tee -a "${LOG}"; }
run() { echo "+ $*" | tee -a "${LOG}"; "$@" 2>&1 | tee -a "${LOG}"; }

say "[1/8] 环境与工具链"
go version | tee -a "${LOG}"
uname -a | tee -a "${LOG}"

say "[2/8] gofmt 格式检查（无输出即合格）"
UNFORMATTED="$(gofmt -l internal/userns cmd/usernscheck)"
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

say "[5/8] 全仓库单元测试（-count=1）"
run go test -count=1 ./... 2>&1 | tee "${REPORT_DIR}/go-test-all.log"

say "[6/8] userns 包竞态检测（-race，并发一致性口径）"
run go test -race -count=1 ./internal/userns/ 2>&1 | tee "${REPORT_DIR}/go-test-userns-race.log"

say "[7/8] 基准（检查热路径/长度 1 边界/分配器）"
run go test -bench='Benchmark' -run='^$' -benchtime=200ms ./internal/userns/ 2>&1 | tee "${REPORT_DIR}/go-bench.log"

say "[8/8] 量化门禁 cmd/usernscheck（写 accept.json/summary.json）"
run go run ./cmd/usernscheck 2>&1 | tee "${REPORT_DIR}/usernscheck.log"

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
