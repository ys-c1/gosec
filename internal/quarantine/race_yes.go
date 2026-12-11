//go:build race

package quarantine

// raceBuild 在 -race 构建下为 true。竞态检测器会显著抬高测试进程的
// 常驻内存（通常数百 MiB），因此 16MiB 的进程 RSS 硬门槛只在非 race 的
// 标准验收运行中断言；并发正确性本身由 go test -race 独立保证。
const raceBuild = true
