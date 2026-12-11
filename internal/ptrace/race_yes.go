//go:build race

package ptrace

// raceBuild 在 -race 构建下为 true。竞态检测器会显著抬高测试进程的
// 常驻内存，因此 8MiB 的进程 RSS 硬门槛只在非 race 的标准验收运行中
// 断言；并发正确性本身由 `go test -race ./internal/ptrace/` 独立保证。
const raceBuild = true
