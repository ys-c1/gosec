#!/usr/bin/env bash
# aslr 重启布局随机化验收闸门：逐条对应题目给出的验收口径。
#
#   1) 启动布局在每次重启间不同            -> TestRandom1200LayoutsDistinctAndValid
#                                             TestCLIRealRestart1200Campaign（真实 1200 子进程）
#   2) 启动耗时 20 毫秒以内               -> 战役闸门 startup_latency_within_20ms
#                                             （父进程 fork/exec→完整输出，逐次 max 判定）
#   3) 1200 次重启分布均匀                -> TestUniformityDeterministicSequence1200 /
#                                             TestRandom1200UniformLoose + 战役卡方闸门
#   4) 常驻内存 8MB 以内                   -> 战役闸门 resident_memory_within_8mb
#                                             （子进程 VmRSS 与 VmHWM 实测）
#   5) 布局种子固定边界不退化              -> TestFixedSeedBoundary1200Deterministic
#                                             TestCLIFixedSeedBoundaryAcrossProcesses +
#                                             战役 fixed-seed 1200 阶段（逐字节同布局）
#   6) 并发启动布局互不相同、读到的一致    -> TestStoreConcurrentPublishAndReadConsistent
#                                             TestCLIConcurrentWaveDistinctConsistent +
#                                             战役 concurrent 64 波（种子重建一致）
#
# 战役产物：
#   artifacts/aslr-campaign.json             全量机器可读报告（含每条观测）
#   artifacts/aslr-campaign.md               实测摘要（闸门明细表）
#   artifacts/aslr-observations-*.jsonl     三阶段逐进程原始观测
#
# 用法：bash scripts/verify_aslr.sh
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v go >/dev/null 2>&1; then
  export PATH="${PATH}:/usr/local/go/bin:/usr/lib/go/bin"
fi
GO="${GO:-go}"

echo "== [1/7] gofmt 检查 =="
unformatted="$(gofmt -l internal/aslr cmd/layout cmd/layoutcampaign)"
if [ -n "${unformatted}" ]; then
  echo "以下文件未格式化，请先 gofmt -w："
  echo "${unformatted}"
  exit 1
fi
echo "gofmt clean"

echo "== [2/7] go vet =="
"${GO}" vet ./internal/aslr/ ./cmd/layout/ ./cmd/layoutcampaign/

echo "== [3/7] aslr 验收测试（详细输出，含真实 1200 次重启战役） =="
"${GO}" test -count=1 -v ./internal/aslr/

echo "== [4/7] 并发竞态检测（-race，重复 2 轮） =="
"${GO}" test -race -count=2 ./internal/aslr/

echo "== [5/7] 构建被重启进程与战役驱动（精简 strip 子进程） =="
mkdir -p bin artifacts
"${GO}" build -ldflags='-s -w' -o bin/gosec-layout ./cmd/layout
"${GO}" build -o bin/gosec-layoutcampaign ./cmd/layoutcampaign

echo "== [6/7] 真实重启战役：随机 1200 + 固定种子 1200 + 并发 64 =="
./bin/gosec-layoutcampaign \
  -bin bin/gosec-layout \
  -n 1200 \
  -fixed-n 1200 \
  -concurrent-n 64 \
  -concurrency 64 \
  -out artifacts/aslr-campaign.json \
  -md artifacts/aslr-campaign.md \
  -jsonl-dir artifacts

echo "== [7/7] 全仓库构建 + 全量测试（20 个骨架模块，-count=1 绕过缓存） =="
"${GO}" build ./...
"${GO}" test -count=1 ./...

echo
echo "ASLR acceptance gate PASSED："
echo "  布局 1200 次重启两两不同（几何键/指纹/种子三重唯一）"
echo "  单次启动 max < 20ms；常驻 VmRSS/VmHWM < 8MiB"
echo "  32 桶卡方均匀；固定种子 1200 次逐字节一致且不降级"
echo "  64 路并发布局互异、种子重建读回一致；-race 全绿"
echo "证据：artifacts/aslr-campaign.md / aslr-campaign.json"
