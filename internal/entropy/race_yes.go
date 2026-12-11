//go:build race

package entropy

// raceBuild 在 go test -race 构建下为 true。
// 竞态检测器会显著抬高进程常驻内存，因此内存硬门槛在 race 构建下
// 只报告不判失败；并发正确性由 -race 独立保证。
const raceBuild = true
