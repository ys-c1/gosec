//go:build !race

package cipher

// raceBuild 在普通构建下为 false，常驻内存预算照常断言。
const raceBuild = false
