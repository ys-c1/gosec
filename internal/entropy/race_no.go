//go:build !race

package entropy

// raceBuild 在普通 go test / go run 构建下为 false。
// 8MiB 常驻内存硬门槛只在标准验收运行中断言。
const raceBuild = false
