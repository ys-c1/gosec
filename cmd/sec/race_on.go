//go:build race

package main

// raceEnabled 标记竞态检测构建。race 运行时自身插桩会让 RSS 增加数十 MB，
// 与应用的常驻内存无关，验收的内存断言在这种构建下不适用。
const raceEnabled = true
